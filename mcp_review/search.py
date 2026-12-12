"""High-performance zero-ReDoS code search using ripgrep with pure-Python fallback."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import site
import sysconfig
import threading
import time
from pathlib import Path
from typing import Any

from .security import (
    MAX_SINGLE_LINE_CHARS,
    FileReadError,
    PathValidationError,
    RepoIgnoreMatcher,
    build_ripgrep_negative_globs,
    clamp_max_answer_chars,
    count_redacted_placeholders,
    expand_glob_braces,
    has_control_chars,
    is_sensitive_file,
    is_symlink_or_junction,
    iter_safe_sorted_entries,
    matches_glob_pattern,
    read_text_file_safe,
    redact_selected_lines,
    validate_path,
)

SEARCH_TIMEOUT_SEC = 5.0
MAX_SCANNED_FILES = 5000
MAX_RG_JSON_LINE_BYTES = 131072  # 128KB safe cap per ripgrep JSON event line
HARD_MAX_MATCHES_PER_FILE = 20
HARD_MAX_MATCHES = 200
HARD_MAX_CONTEXT_LINES = 5

_RG_LOCK = threading.Lock()
_RG_EXE_CACHE: str | None = None
_RG_PROBED: bool = False


def resolve_ripgrep_executable() -> str | None:
    """Locate precompiled rg executable thread-safely (env -> PATH -> Python Scripts fallback)."""
    global _RG_EXE_CACHE, _RG_PROBED
    with _RG_LOCK:
        if _RG_PROBED:
            return _RG_EXE_CACHE

        found: str | None = None
        env_path = os.environ.get("RIPGREP_PATH", "").strip()
        if env_path and os.path.isfile(env_path):
            found = env_path

        if found is None:
            which_rg = shutil.which("rg")
            if which_rg:
                found = which_rg

        if found is None:
            exe_name = "rg.exe" if os.name == "nt" else "rg"
            candidates: list[Path] = []
            try:
                scripts_dir = sysconfig.get_path("scripts")
                if scripts_dir:
                    candidates.append(Path(scripts_dir) / exe_name)
            except Exception:
                pass

            try:
                user_site = site.getusersitepackages()
                if user_site:
                    candidates.append(Path(user_site).parent / "Scripts" / exe_name)
                    candidates.append(Path(user_site).parent / "bin" / exe_name)
            except Exception:
                pass

            try:
                for sp in site.getsitepackages():
                    candidates.append(Path(sp).parent / "Scripts" / exe_name)
                    candidates.append(Path(sp).parent / "bin" / exe_name)
            except Exception:
                pass

            for cand in candidates:
                if cand.is_file():
                    found = str(cand)
                    break

        _RG_EXE_CACHE = found
        _RG_PROBED = True
        return _RG_EXE_CACHE


def _validate_file_glob(file_glob: str) -> tuple[str, str]:
    if not file_glob:
        return "", ""
    if has_control_chars(file_glob):
        return "", "file_glob contains illegal control characters."
    cleaned = file_glob.strip()
    if not cleaned:
        return "", ""
    if cleaned.startswith("-"):
        return "", "file_glob must not start with '-'."
    if cleaned.startswith("!"):
        return "", "file_glob must be a positive glob pattern (must not start with '!')."
    try:
        expand_glob_braces(cleaned)
    except ValueError as exc:
        return "", str(exc)
    return cleaned, ""


async def _read_bounded_line(
    stream: asyncio.StreamReader,
    buf: bytearray,
    deadline: float,
    max_line_bytes: int = MAX_RG_JSON_LINE_BYTES,
) -> tuple[bytes | None, bool, bool]:
    """
    Chunked streaming line reader immune to asyncio StreamReader's 64KB readline limit.
    Returns (line_bytes_or_None_on_EOF, oversized, timed_out).
    """
    dropping = False
    while True:
        nl_idx = buf.find(b"\n")
        if nl_idx != -1:
            if dropping:
                del buf[: nl_idx + 1]
                return b"", True, False
            line = bytes(buf[: nl_idx + 1])
            del buf[: nl_idx + 1]
            return line, False, False

        if not dropping and len(buf) > max_line_bytes:
            dropping = True
            buf.clear()

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, False, True
        try:
            chunk = await asyncio.wait_for(stream.read(65536), timeout=remaining)
        except asyncio.TimeoutError:
            return None, False, True

        if not chunk:
            if dropping:
                return b"", True, False
            if buf:
                line = bytes(buf)
                buf.clear()
                return line, False, False
            return None, False, False

        if dropping:
            nl_in_chunk = chunk.find(b"\n")
            if nl_in_chunk != -1:
                buf.extend(chunk[nl_in_chunk + 1 :])
                return b"", True, False
        else:
            buf.extend(chunk)


async def _search_with_ripgrep(
    rg_exe: str,
    repo_real: str,
    target_real: str,
    *,
    query: str,
    is_regex: bool,
    file_glob: str,
    case_sensitive: bool,
    context_lines: int,
    max_matches: int,
    max_matches_per_file: int,
    max_answer_chars: int,
) -> dict[str, Any]:
    matcher = RepoIgnoreMatcher(repo_real)

    cmd = [
        rg_exe,
        "--hidden",
        "--json",
        "--max-filesize",
        "1M",
        "--max-columns",
        str(MAX_SINGLE_LINE_CHARS),
        "--no-messages",
        "--sort",
        "path",
    ]
    if context_lines > 0:
        cmd.extend(["--context", str(context_lines)])
    if not case_sensitive:
        cmd.append("-i")
    if not is_regex:
        cmd.append("-F")

    # Positive caller globs FIRST so forced negative exclusion globs ALWAYS win (last-match-wins in rg).
    # Pass pre-expanded sub-globs so ripgrep, single-file short-circuit, and python-fallback share identical semantics.
    if file_glob:
        for sub_glob in expand_glob_braces(file_glob):
            cmd.extend(["--glob", sub_glob])

    # Exclude dirs/lockfiles/sensitive files via negative globs ONLY (case-insensitive --iglob on Windows)
    neg_flag = "--iglob" if os.name == "nt" else "--glob"
    for neg in build_ripgrep_negative_globs():
        cmd.extend([neg_flag, neg])

    # Always use -e <query> -- <target> so leading '-' queries are never parsed as options
    cmd.extend(["-e", query, "--", target_real])

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=repo_real,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    timed_out = False
    truncated = False
    skipped_long_lines = 0
    total_matches_kept = 0
    files_seen = 0

    # Per-file collection: rel_posix -> {"lines": dict[int, tuple[str, bool]], "match_count": int, "file_truncated": bool, "real_path": str}
    file_results: dict[str, dict[str, Any]] = {}
    file_order: list[str] = []
    cur_file_allowed = False
    cur_rel_posix = ""
    cur_real_path = ""
    cur_pending_pre: list[tuple[int, str]] = []
    cur_last_kept_match_line: int | None = None

    deadline = time.monotonic() + SEARCH_TIMEOUT_SEC
    stderr_chunks: list[bytes] = []

    async def _drain_stderr() -> None:
        if proc.stderr is None:
            return
        while True:
            chunk = await proc.stderr.read(4096)
            if not chunk:
                break
            if sum(len(c) for c in stderr_chunks) < 65536:
                stderr_chunks.append(chunk)

    stderr_task = asyncio.create_task(_drain_stderr())
    stdout_buf = bytearray()

    try:
        assert proc.stdout is not None
        while True:
            raw_line, oversized, hit_timeout = await _read_bounded_line(proc.stdout, stdout_buf, deadline)
            if hit_timeout:
                timed_out = True
                break
            if raw_line is None:
                break
            if oversized:
                skipped_long_lines += 1
                continue

            try:
                event = json.loads(raw_line.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue

            etype = event.get("type")
            data = event.get("data") or {}

            if etype == "begin":
                files_seen += 1
                cur_pending_pre = []
                cur_last_kept_match_line = None
                if files_seen > MAX_SCANNED_FILES:
                    truncated = True
                    break
                path_text = (data.get("path") or {}).get("text", "")

                def _check_begin(pt: str) -> tuple[bool, str, str]:
                    try:
                        vp = validate_path(repo_real, pt, allow_missing=False, allow_dir=False)
                    except PathValidationError:
                        return False, "", ""
                    ignored, _ = matcher.should_ignore_file(vp.rel_posix, include_gitignore=True)
                    if ignored or is_sensitive_file(vp.rel_posix):
                        return False, "", ""
                    if file_glob and not matches_glob_pattern(vp.rel_posix, file_glob):
                        return False, "", ""
                    return True, vp.rel_posix, vp.real_path

                cur_file_allowed, cur_rel_posix, cur_real_path = await asyncio.to_thread(_check_begin, path_text)
                continue

            if etype == "end":
                cur_file_allowed = False
                cur_rel_posix = ""
                cur_real_path = ""
                cur_pending_pre = []
                cur_last_kept_match_line = None
                continue

            if not cur_file_allowed or not cur_rel_posix:
                continue

            if etype in ("match", "context"):
                lines_obj = data.get("lines") or {}
                line_text = lines_obj.get("text")
                if line_text is None:
                    # Binary / omitted by rg
                    if etype == "match":
                        skipped_long_lines += 1
                    continue
                line_text = line_text.rstrip("\r\n")
                if len(line_text) > MAX_SINGLE_LINE_CHARS:
                    if etype == "match":
                        skipped_long_lines += 1
                    continue

                line_no = int(data.get("line_number") or 0)
                if line_no <= 0:
                    continue

                rec = file_results.get(cur_rel_posix)
                if etype == "match":
                    if rec is not None and rec["match_count"] >= max_matches_per_file:
                        rec["file_truncated"] = True
                        truncated = True
                        cur_pending_pre = []
                        continue

                    if total_matches_kept >= max_matches:
                        truncated = True
                        break

                    if rec is None:
                        rec = {"lines": {}, "match_count": 0, "file_truncated": False, "real_path": cur_real_path}
                        file_results[cur_rel_posix] = rec
                        file_order.append(cur_rel_posix)

                    # Commit only relevant pre-context lines belonging to this kept match
                    for pre_no, pre_txt in cur_pending_pre:
                        if 0 < line_no - pre_no <= context_lines and pre_no not in rec["lines"]:
                            rec["lines"][pre_no] = (pre_txt, False)
                    cur_pending_pre = []

                    rec["lines"][line_no] = (line_text, True)
                    rec["match_count"] += 1
                    total_matches_kept += 1
                    cur_last_kept_match_line = line_no
                else:
                    # Context line: keep immediately ONLY if it is post-context of an already-kept match;
                    # otherwise buffer as pending pre-context only if this file can still accept more matches.
                    if (
                        rec is not None
                        and cur_last_kept_match_line is not None
                        and 0 < line_no - cur_last_kept_match_line <= context_lines
                    ):
                        if line_no not in rec["lines"]:
                            rec["lines"][line_no] = (line_text, False)
                    elif (
                        context_lines > 0
                        and total_matches_kept < max_matches
                        and (rec is None or rec["match_count"] < max_matches_per_file)
                    ):
                        cur_pending_pre.append((line_no, line_text))
                        if len(cur_pending_pre) > context_lines:
                            cur_pending_pre = cur_pending_pre[-context_lines:]
    finally:
        if timed_out or truncated:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except Exception:
            try:
                proc.kill()
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                pass
        try:
            await asyncio.wait_for(stderr_task, timeout=1.0)
        except Exception:
            stderr_task.cancel()

    stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
    if not timed_out and not truncated and proc.returncode == 2 and stderr_text:
        return {
            "ok": False,
            "error_code": "invalid_regex" if is_regex else "search_error",
            "error": stderr_text,
            "search_engine": "ripgrep",
        }

    valid_order = [fp for fp in file_order if file_results[fp]["match_count"] > 0]
    return await asyncio.to_thread(
        _format_search_response,
        search_engine="ripgrep",
        query=query,
        repo_real=repo_real,
        file_order=valid_order,
        file_results=file_results,
        total_matches=total_matches_kept,
        truncated=truncated or timed_out,
        timed_out=timed_out,
        skipped_long_lines=skipped_long_lines,
        max_answer_chars=max_answer_chars,
    )


def _search_python_fallback_sync(
    repo_real: str,
    target_real: str,
    *,
    query: str,
    is_regex: bool,
    file_glob: str,
    case_sensitive: bool,
    context_lines: int,
    max_matches: int,
    max_matches_per_file: int,
    max_answer_chars: int,
) -> dict[str, Any]:
    matcher = RepoIgnoreMatcher(repo_real)
    flags = 0 if case_sensitive else re.IGNORECASE
    if is_regex:
        try:
            compiled = re.compile(query, flags)
        except re.error as exc:
            return {
                "ok": False,
                "error_code": "invalid_regex",
                "error": f"Invalid regex pattern: {exc}",
                "search_engine": "python-fallback",
            }
    else:
        compiled = re.compile(re.escape(query), flags)

    deadline = time.monotonic() + SEARCH_TIMEOUT_SEC
    timed_out = False
    truncated = False
    skipped_long_lines = 0
    total_matches_kept = 0
    files_scanned = 0

    file_results: dict[str, dict[str, Any]] = {}
    file_order: list[str] = []

    def _scan_file(file_real: str, rel_posix: str, resolved_rel_posix: str | None = None) -> None:
        nonlocal files_scanned, skipped_long_lines, total_matches_kept, truncated, timed_out
        if files_scanned >= MAX_SCANNED_FILES:
            truncated = True
            return
        files_scanned += 1
        ignored, _ = matcher.should_ignore_file(rel_posix, include_gitignore=True)
        if ignored or is_sensitive_file(rel_posix):
            return
        if resolved_rel_posix and resolved_rel_posix != rel_posix:
            r_ignored, _ = matcher.should_ignore_file(resolved_rel_posix, include_gitignore=True)
            if r_ignored or is_sensitive_file(resolved_rel_posix):
                return
        if file_glob and not matches_glob_pattern(rel_posix, file_glob):
            return
        try:
            vp = validate_path(repo_real, rel_posix, allow_missing=False, allow_dir=False)
            content = read_text_file_safe(vp)
        except (PathValidationError, FileReadError):
            return

        lines = content.lines
        rec: dict[str, Any] | None = None
        query_lower = query.lower() if (not is_regex and not case_sensitive) else ""
        for idx, line in enumerate(lines):
            if (idx & 255) == 255 and time.monotonic() >= deadline:
                timed_out = True
                return
            if len(line) > MAX_SINGLE_LINE_CHARS:
                # Match ripgrep --max-columns semantics: count long line if it matches literal query (or skip safely for regex)
                if is_regex:
                    skipped_long_lines += 1
                elif (query in line) if case_sensitive else (query_lower in line.lower()):
                    skipped_long_lines += 1
                continue
            if compiled.search(line):
                if rec is not None and rec["match_count"] >= max_matches_per_file:
                    rec["file_truncated"] = True
                    truncated = True
                    return
                if total_matches_kept >= max_matches:
                    truncated = True
                    return
                if rec is None:
                    rec = {"lines": {}, "match_count": 0, "file_truncated": False, "full_text": content.text}
                    file_results[rel_posix] = rec
                    file_order.append(rel_posix)

                line_no = idx + 1
                rec["lines"][line_no] = (line, True)
                rec["match_count"] += 1
                total_matches_kept += 1

                if context_lines > 0:
                    start_c = max(0, idx - context_lines)
                    end_c = min(len(lines) - 1, idx + context_lines)
                    for c_idx in range(start_c, end_c + 1):
                        c_no = c_idx + 1
                        if c_no in rec["lines"]:
                            continue
                        c_line = lines[c_idx]
                        if len(c_line) > MAX_SINGLE_LINE_CHARS:
                            continue
                        rec["lines"][c_no] = (c_line, False)

    if os.path.isfile(target_real):
        rel = os.path.relpath(target_real, repo_real).replace("\\", "/")
        _scan_file(target_real, rel)
    else:
        stack: list[tuple[str, str]] = [(target_real, "" if target_real == repo_real else os.path.relpath(target_real, repo_real).replace("\\", "/"))]
        visited_real_dirs: set[str] = {os.path.normcase(target_real)}
        while stack:
            if time.monotonic() >= deadline:
                timed_out = True
                break
            if truncated or timed_out:
                break
            cur_dir, cur_rel = stack.pop()
            entries = iter_safe_sorted_entries(cur_dir)
            subdirs: list[tuple[str, str]] = []
            for entry in entries:
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                if truncated or timed_out:
                    break
                entry_rel = entry.name if not cur_rel else f"{cur_rel}/{entry.name}"
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                    is_file = entry.is_file(follow_symlinks=False)
                except OSError:
                    continue
                target_rel_for_ignore = entry_rel
                if is_symlink_or_junction(entry):
                    try:
                        vp = validate_path(repo_real, entry_rel, allow_missing=False, allow_dir=True)
                        is_dir = vp.is_dir
                        is_file = vp.is_file
                        resolved_fs = vp.real_path
                        target_rel_for_ignore = vp.rel_posix
                    except PathValidationError:
                        continue
                else:
                    resolved_fs = entry.path
                if is_dir:
                    norm_d = os.path.normcase(resolved_fs)
                    if (
                        norm_d not in visited_real_dirs
                        and not matcher.should_prune_dir(entry_rel)
                        and (target_rel_for_ignore == entry_rel or not matcher.should_prune_dir(target_rel_for_ignore))
                    ):
                        visited_real_dirs.add(norm_d)
                        subdirs.append((resolved_fs, entry_rel))
                elif is_file:
                    _scan_file(resolved_fs, entry_rel, target_rel_for_ignore)
            # Reverse push to preserve alphabetical traversal order
            for sd in reversed(subdirs):
                stack.append(sd)

    return _format_search_response(
        search_engine="python-fallback",
        query=query,
        repo_real=repo_real,
        file_order=file_order,
        file_results=file_results,
        total_matches=total_matches_kept,
        truncated=truncated or timed_out,
        timed_out=timed_out,
        skipped_long_lines=skipped_long_lines,
        max_answer_chars=max_answer_chars,
    )


def _load_full_text_for_pem_guard(repo_real: str, rel_posix: str, rec: dict[str, Any]) -> str | None:
    """Load full normalized file text for PEM multiline guard on matched files."""
    if "full_text" in rec:
        return rec["full_text"]
    try:
        vp = validate_path(repo_real, rel_posix, allow_missing=False, allow_dir=False)
        return read_text_file_safe(vp).text
    except (PathValidationError, FileReadError):
        return None


def _format_search_response(
    *,
    search_engine: str,
    query: str,
    repo_real: str,
    file_order: list[str],
    file_results: dict[str, dict[str, Any]],
    total_matches: int,
    truncated: bool,
    timed_out: bool,
    skipped_long_lines: int,
    max_answer_chars: int,
) -> dict[str, Any]:
    """Pack search results into compact JSON envelope + PEM-safe redacted snippets within budget."""
    budget = clamp_max_answer_chars(max_answer_chars)

    files_out: list[dict[str, Any]] = []
    omitted_items: list[dict[str, Any]] = []
    redacted_total = 0

    display_query = query if len(query) <= 120 else (query[:117] + "...")
    resp: dict[str, Any] = {
        "ok": True,
        "search_engine": search_engine,
        "query": display_query,
        "total_matches": total_matches,
        "files_matched": len(file_order),
        "truncated": truncated,
        "timed_out": timed_out,
        "skipped_long_lines": skipped_long_lines,
        "redacted_secrets_count": 0,
        "results": files_out,
        "omitted_items": omitted_items,
    }

    used = len(json.dumps(resp, ensure_ascii=False)) + 40
    omitted_overflow = 0

    for idx, rel_posix in enumerate(file_order):
        rec = file_results[rel_posix]
        line_map: dict[int, tuple[str, bool]] = rec["lines"]
        sorted_nos = sorted(line_map.keys())
        raw_items: list[tuple[int, str, object]] = [
            (ln, line_map[ln][0], line_map[ln][1]) for ln in sorted_nos
        ]
        full_text = _load_full_text_for_pem_guard(repo_real, rel_posix, rec)
        redacted_items, r_cnt = redact_selected_lines(full_text, raw_items)

        snippet_lines: list[str] = []
        prev_no: int | None = None
        for ln, text, is_match_obj in redacted_items:
            if prev_no is not None and ln > prev_no + 1:
                snippet_lines.append("--")
            marker = ":" if bool(is_match_obj) else "-"
            snippet_lines.append(f"{ln}{marker} {text}")
            prev_no = ln

        file_entry: dict[str, Any] = {
            "path": rel_posix,
            "match_count": rec["match_count"],
            "file_truncated": bool(rec["file_truncated"]),
            "snippet": "\n".join(snippet_lines),
        }
        entry_cost = len(json.dumps(file_entry, ensure_ascii=False)) + 2
        if used + entry_cost <= budget - 32:
            files_out.append(file_entry)
            redacted_total += r_cnt
            used += entry_cost
        elif not files_out:
            # File #1 alone exceeds tight budget: trim cleanly by full line boundary within exact JSON budget
            stub = dict(file_entry, snippet="", file_truncated=True)
            remaining_after_stub = max(0, budget - used - len(json.dumps(stub, ensure_ascii=False)) - 2)
            reserve = min(120, remaining_after_stub // 2) if idx + 1 < len(file_order) else 16
            allowed = max(0, remaining_after_stub - reserve)
            kept: list[str] = []
            c_used = 0
            for sln in snippet_lines:
                esc_len = (len(json.dumps(sln, ensure_ascii=False)) - 2) + (2 if kept else 0)
                if c_used + esc_len > allowed:
                    if not kept and allowed > 8:
                        suffix = "..."
                        lo, hi = 0, len(sln)
                        while lo < hi:
                            mid = (lo + hi + 1) // 2
                            if len(json.dumps(sln[:mid] + suffix, ensure_ascii=False)) - 2 <= allowed:
                                lo = mid
                            else:
                                hi = mid - 1
                        if lo > 0:
                            kept.append(sln[:lo] + suffix)
                    break
                kept.append(sln)
                c_used += esc_len
            stub["snippet"] = "\n".join(kept)
            files_out.append(stub)
            redacted_total += count_redacted_placeholders(stub["snippet"])
            used += len(json.dumps(stub, ensure_ascii=False)) + 2
            resp["truncated"] = True
        else:
            omit_rec = {"path": rel_posix, "match_count": rec["match_count"], "reason": "budget_exceeded"}
            omit_cost = len(json.dumps(omit_rec, ensure_ascii=False)) + 2
            if used + omit_cost <= budget - 36:
                omitted_items.append(omit_rec)
                used += omit_cost
            else:
                omitted_overflow += 1
            resp["truncated"] = True

    if omitted_overflow > 0:
        resp["omitted_items_truncated_count"] = omitted_overflow
    resp["redacted_secrets_count"] = redacted_total
    return resp


async def search_code_service(
    repo_real: str,
    *,
    query: str,
    is_regex: bool = False,
    path: str = "",
    file_glob: str = "",
    case_sensitive: bool = True,
    context_lines: int = 1,
    max_matches: int = 30,
    max_matches_per_file: int = 5,
    max_answer_chars: int = 20000,
) -> dict[str, Any]:
    """Search repository code using ripgrep (or Python fallback) with strict safety & anti-flood caps."""
    if not isinstance(query, str) or query == "":
        return {"ok": False, "error_code": "invalid_arguments", "error": "query must be a non-empty string."}
    if has_control_chars(query):
        return {"ok": False, "error_code": "invalid_arguments", "error": "query contains illegal control characters."}

    # Pre-validate regex cleanly before invoking engine
    if is_regex:
        try:
            re.compile(query)
        except re.error as exc:
            return {"ok": False, "error_code": "invalid_regex", "error": f"Invalid regex pattern: {exc}"}

    clean_glob, glob_err = _validate_file_glob(file_glob)
    if glob_err:
        return {"ok": False, "error_code": "invalid_arguments", "error": glob_err}

    try:
        vp = await asyncio.to_thread(
            validate_path, repo_real, path, allow_missing=False, allow_dir=True, allow_root=True
        )
    except PathValidationError as exc:
        return {"ok": False, "error_code": exc.code, "error": exc.message}

    if vp.is_file and is_sensitive_file(vp.rel_posix):
        return {"ok": False, "error_code": "blocked_sensitive_file", "error": f"Sensitive file is blocked: {vp.rel_posix}"}

    if vp.is_file and clean_glob and not matches_glob_pattern(vp.rel_posix, clean_glob):
        rg_exe = resolve_ripgrep_executable()
        return {
            "ok": True,
            "search_engine": "ripgrep" if rg_exe else "python-fallback",
            "query": query if len(query) <= 120 else (query[:117] + "..."),
            "total_matches": 0,
            "files_matched": 0,
            "truncated": False,
            "timed_out": False,
            "skipped_long_lines": 0,
            "redacted_secrets_count": 0,
            "results": [],
            "omitted_items": [],
        }

    ctx_lines = max(0, min(int(context_lines), HARD_MAX_CONTEXT_LINES))
    max_m = max(1, min(int(max_matches), HARD_MAX_MATCHES))
    max_per_file = max(1, min(int(max_matches_per_file), HARD_MAX_MATCHES_PER_FILE))

    rg_exe = resolve_ripgrep_executable()
    if rg_exe:
        return await _search_with_ripgrep(
            rg_exe,
            repo_real,
            vp.real_path,
            query=query,
            is_regex=is_regex,
            file_glob=clean_glob,
            case_sensitive=case_sensitive,
            context_lines=ctx_lines,
            max_matches=max_m,
            max_matches_per_file=max_per_file,
            max_answer_chars=max_answer_chars,
        )

    return await asyncio.to_thread(
        _search_python_fallback_sync,
        repo_real,
        vp.real_path,
        query=query,
        is_regex=is_regex,
        file_glob=clean_glob,
        case_sensitive=case_sensitive,
        context_lines=ctx_lines,
        max_matches=max_m,
        max_matches_per_file=max_per_file,
        max_answer_chars=max_answer_chars,
    )
