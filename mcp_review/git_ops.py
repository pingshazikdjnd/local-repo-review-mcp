"""Safe async local Git execution, workspace metadata, change index, and annotated diff pagination."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import threading
import time
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .security import (
    MAX_FILE_SIZE_BYTES,
    REDACTED_PLACEHOLDER,
    FileReadError,
    PathValidationError,
    RepoIgnoreMatcher,
    clamp_max_answer_chars,
    count_redacted_placeholders,
    find_pem_line_spans,
    has_control_chars,
    is_binary_file,
    is_forced_ignored_file,
    is_in_git_dir,
    is_path_in_forced_ignored_dir,
    is_sensitive_file,
    read_text_file_safe,
    redact_secrets,
    truncate_long_line,
    validate_path,
)

GIT_TIMEOUT_SEC = 15.0
GIT_MAX_BUFFER_BYTES = 32 * 1024 * 1024
EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
HARD_MAX_DIFF_LINES = 600
DEFAULT_DIFF_LINES = 400
MAX_COMMITS_SUMMARY = 20
MAX_COMMIT_LINE_CHARS = 120

_GIT_EXE_CACHE: str | None = None
_GIT_EXE_LOCK = threading.Lock()
_FILTER_CACHE_LOCK = threading.Lock()
# Cache key: (repo_real, (common_config_mtime_ns, worktree_config_mtime_ns, head_sig)) -> list[(key, val)]
_FILTER_OVERRIDES_CACHE: dict[tuple[str, tuple[int, int, str]], list[tuple[str, str]]] = {}
_SAFE_EOL_CACHE_TTL_SEC = 30.0
_SAFE_EOL_CACHE_MAX_ENTRIES = 64
_SAFE_EOL_CACHE_LOCK = threading.Lock()
# Cache key: (repo_real, (common_config_mtime_ns, worktree_config_mtime_ns, head_sig), env_config_sig)
_SAFE_EOL_CACHE: dict[
    tuple[str, tuple[int, int, str], tuple[str | None, str | None, str | None]],
    tuple[float, list[tuple[str, str]]],
] = {}
_SAFE_EOL_INFLIGHT: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop,
    dict[
        tuple[str, tuple[int, int, str], tuple[str | None, str | None, str | None]],
        asyncio.Task[list[tuple[str, str]]],
    ],
] = weakref.WeakKeyDictionary()
_HUNK_HEADER_RE = re.compile(r"^(@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@)(.*)$")

_DANGEROUS_GIT_ENV_VARS = frozenset({
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_EXEC_PATH",
    "GIT_DIFF_OPTS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
})


def resolve_git_executable() -> str | None:
    """Resolve the real git executable path once at startup (safe with shell=False on Windows)."""
    global _GIT_EXE_CACHE
    with _GIT_EXE_LOCK:
        if _GIT_EXE_CACHE is not None:
            return _GIT_EXE_CACHE

        found = shutil.which("git")
        if found:
            _GIT_EXE_CACHE = found
            return found

        if os.name == "nt":
            candidates = [
                r"D:\software\Git\cmd\git.exe",
                r"C:\Program Files\Git\cmd\git.exe",
                r"C:\Program Files (x86)\Git\cmd\git.exe",
            ]
            for cand in candidates:
                if os.path.isfile(cand):
                    _GIT_EXE_CACHE = cand
                    return cand
        return None


def _build_safe_git_env(extra_overrides: list[tuple[str, str]] | None = None) -> dict[str, str]:
    """Build hardened environment for read-only git execution (blocks hooks/fsmonitor/pager/filter RCE)."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith("GIT_CONFIG_")
        and k.upper() not in _DANGEROUS_GIT_ENV_VARS
    }
    devnull = r"\\.\nul" if os.name == "nt" else os.devnull
    overrides: list[tuple[str, str]] = [
        ("core.fsmonitor", "false"),
        ("core.hooksPath", devnull),
        ("core.pager", "cat"),
        ("core.untrackedCache", "false"),
        ("diff.submodule", "short"),
        ("maintenance.auto", "false"),
        ("core.sshCommand", "false"),
        ("core.gitProxy", "none"),
    ]
    if extra_overrides:
        overrides.extend(extra_overrides)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    # Official Git mechanism to disable global config cleanly on Windows & POSIX
    env["GIT_CONFIG_GLOBAL"] = ""
    env["LC_ALL"] = "C.UTF-8"
    env["LANG"] = "C.UTF-8"
    env["GIT_CONFIG_COUNT"] = str(len(overrides))
    for idx, (k, v) in enumerate(overrides):
        env[f"GIT_CONFIG_KEY_{idx}"] = k
        env[f"GIT_CONFIG_VALUE_{idx}"] = v
    return env


def _build_safe_eol_probe_env() -> dict[str, str]:
    """
    Build isolated environment for read-only EOL config probing.
    Strips dangerous Git override vars and GIT_CONFIG_COUNT/KEY_*/VALUE_*, while preserving
    GIT_CONFIG_GLOBAL / GIT_CONFIG_SYSTEM / GIT_CONFIG_NOSYSTEM so native precedence works.
    """
    env = {
        k: v
        for k, v in os.environ.items()
        if (ku := k.upper()) not in _DANGEROUS_GIT_ENV_VARS
        and ku != "GIT_CONFIG_COUNT"
        and not ku.startswith("GIT_CONFIG_KEY_")
        and not ku.startswith("GIT_CONFIG_VALUE_")
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["LC_ALL"] = "C.UTF-8"
    env["LANG"] = "C.UTF-8"
    return env


def _safe_stat_mtime_ns(path: str) -> int:
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return 0


def _read_git_head_sig(git_dir: str) -> str:
    """Read first line of `git_dir/HEAD` (up to 256 bytes) so branch switches invalidate `[includeIf "onbranch:..."]` caches."""
    try:
        with open(os.path.join(git_dir, "HEAD"), "rb") as fh:
            raw = fh.read(256)
        lines = raw.splitlines()
        return lines[0].decode("utf-8", errors="replace").strip() if lines else ""
    except OSError:
        return ""


def _locate_git_config_mtimes_ns(repo_real: str) -> tuple[int, int, str]:
    """
    Return `(common_config_mtime_ns, worktree_config_mtime_ns, head_sig)` for normal repos,
    submodules, and linked worktrees (supporting `.git` files with `gitdir:` and `commondir`).
    """
    try:
        dot_git = os.path.join(repo_real, ".git")
        if os.path.isfile(dot_git):
            with open(dot_git, "r", encoding="utf-8", errors="replace") as fh:
                first_line = fh.readline().strip()
            if not first_line.lower().startswith("gitdir:"):
                return (0, 0, "")
            raw_dir = first_line[7:].strip()
            git_dir = raw_dir if os.path.isabs(raw_dir) else os.path.normpath(os.path.join(repo_real, raw_dir))
            head_sig = _read_git_head_sig(git_dir)
            commondir_file = os.path.join(git_dir, "commondir")
            if os.path.isfile(commondir_file):
                with open(commondir_file, "r", encoding="utf-8", errors="replace") as fh:
                    raw_common = fh.readline().strip()
                if not raw_common:
                    return (0, 0, head_sig)
                common_dir = (
                    raw_common
                    if os.path.isabs(raw_common)
                    else os.path.normpath(os.path.join(git_dir, raw_common))
                )
                return (
                    _safe_stat_mtime_ns(os.path.join(common_dir, "config")),
                    _safe_stat_mtime_ns(os.path.join(git_dir, "config.worktree")),
                    head_sig,
                )
            return (_safe_stat_mtime_ns(os.path.join(git_dir, "config")), 0, head_sig)

        head_sig = _read_git_head_sig(dot_git)
        return (
            _safe_stat_mtime_ns(os.path.join(dot_git, "config")),
            _safe_stat_mtime_ns(os.path.join(dot_git, "config.worktree")),
            head_sig,
        )
    except OSError:
        return (0, 0, "")


def clear_safe_eol_cache() -> None:
    """Clear cached effective EOL overrides (primarily for isolated tests)."""
    with _SAFE_EOL_CACHE_LOCK:
        _SAFE_EOL_CACHE.clear()


def _parse_safe_eol_config_z(stdout_bytes: bytes) -> list[tuple[str, str]]:
    """
    Two-phase NUL-delimited parser for `core.autocrlf` and `core.eol`:
    Phase 1: let later scopes overwrite earlier ones on raw keys (no validation yet) so an
             invalid/empty local override NEVER falls back to a shadowed global/system value.
    Phase 2: strictly normalize and whitelist only the final winning value per key.
    """
    raw_winning: dict[str, str | None] = {}
    for chunk in stdout_bytes.split(b"\x00"):
        if not chunk:
            continue
        rec = chunk.decode("utf-8", errors="replace")
        if "\n" in rec:
            raw_k, raw_v = rec.split("\n", 1)
            raw_winning[raw_k.lower()] = raw_v
        else:
            # Valueless key in git config (e.g. `[core]\n\tautocrlf`) has no `\n`
            raw_winning[rec.lower()] = None

    overrides: list[tuple[str, str]] = []
    if "core.autocrlf" in raw_winning:
        val = raw_winning["core.autocrlf"]
        if val is None:
            overrides.append(("core.autocrlf", "true"))
        else:
            s = val.strip().lower()
            if s in ("", "false", "no", "off", "0"):
                overrides.append(("core.autocrlf", "false"))
            elif s in ("true", "yes", "on", "1"):
                overrides.append(("core.autocrlf", "true"))
            elif s == "input":
                overrides.append(("core.autocrlf", "input"))

    if "core.eol" in raw_winning:
        val = raw_winning["core.eol"]
        if val is not None:
            s = val.strip().lower()
            if s in ("lf", "crlf", "native"):
                overrides.append(("core.eol", s))

    return overrides


async def _get_effective_safe_eol_overrides(repo_real: str) -> list[tuple[str, str]]:
    """
    Probe effective `core.autocrlf` / `core.eol` across system -> global -> include -> local -> worktree
    using a hardened read-only subprocess, cached with 30s TTL and per-event-loop deduplication.
    """
    git_exe = resolve_git_executable()
    if not git_exe:
        return []

    mtimes = await asyncio.to_thread(_locate_git_config_mtimes_ns, repo_real)
    env_config_sig = (
        os.environ.get("GIT_CONFIG_NOSYSTEM"),
        os.environ.get("GIT_CONFIG_SYSTEM"),
        os.environ.get("GIT_CONFIG_GLOBAL"),
    )
    cache_key = (repo_real, mtimes, env_config_sig)

    now = time.monotonic()
    with _SAFE_EOL_CACHE_LOCK:
        entry = _SAFE_EOL_CACHE.get(cache_key)
        if entry is not None:
            expires_at, cached_val = entry
            if now < expires_at:
                return list(cached_val)
            _SAFE_EOL_CACHE.pop(cache_key, None)

    loop = asyncio.get_running_loop()

    async def _probe_and_cache() -> list[tuple[str, str]]:
        devnull = r"\\.\nul" if os.name == "nt" else os.devnull
        cmd = [
            git_exe,
            "--no-pager",
            "-c",
            "core.pager=cat",
            "-c",
            "core.fsmonitor=false",
            "-c",
            f"core.hooksPath={devnull}",
            "-c",
            "core.sshCommand=false",
            "config",
            "-z",
            "--includes",
            "--get-regexp",
            r"^core\.(autocrlf|eol)$",
        ]
        res = await _exec_git_process(
            cmd,
            cwd=repo_real,
            env=_build_safe_eol_probe_env(),
            timeout=5.0,
            max_buffer_bytes=1024 * 1024,
        )
        if res.timed_out or res.truncated_buffer or res.returncode not in (0, 1):
            return []

        parsed = _parse_safe_eol_config_z(res.stdout_bytes) if res.returncode == 0 else []
        now_write = time.monotonic()
        with _SAFE_EOL_CACHE_LOCK:
            expired = [k for k, (exp, _) in _SAFE_EOL_CACHE.items() if now_write >= exp]
            for k in expired:
                _SAFE_EOL_CACHE.pop(k, None)
            if len(_SAFE_EOL_CACHE) >= _SAFE_EOL_CACHE_MAX_ENTRIES:
                oldest_key = next(iter(_SAFE_EOL_CACHE))
                _SAFE_EOL_CACHE.pop(oldest_key, None)
            _SAFE_EOL_CACHE[cache_key] = (now_write + _SAFE_EOL_CACHE_TTL_SEC, list(parsed))
        return list(parsed)

    with _SAFE_EOL_CACHE_LOCK:
        now_recheck = time.monotonic()
        entry = _SAFE_EOL_CACHE.get(cache_key)
        if entry is not None:
            expires_at, cached_val = entry
            if now_recheck < expires_at:
                return list(cached_val)
            _SAFE_EOL_CACHE.pop(cache_key, None)

        loop_inflight = _SAFE_EOL_INFLIGHT.get(loop)
        if loop_inflight is None:
            loop_inflight = {}
            _SAFE_EOL_INFLIGHT[loop] = loop_inflight

        task = loop_inflight.get(cache_key)
        if task is None:
            task = loop.create_task(_probe_and_cache())
            loop_inflight[cache_key] = task

            def _cleanup(done_task: asyncio.Task[list[tuple[str, str]]]) -> None:
                if not done_task.cancelled():
                    try:
                        _ = done_task.exception()
                    except BaseException:
                        pass
                with _SAFE_EOL_CACHE_LOCK:
                    cur = _SAFE_EOL_INFLIGHT.get(loop)
                    if cur is not None and cur.get(cache_key) is done_task:
                        cur.pop(cache_key, None)

            task.add_done_callback(_cleanup)

    return list(await asyncio.shield(task))


async def _get_repo_filter_overrides(repo_real: str) -> list[tuple[str, str]]:
    """
    Discover any repository-defined `filter.<driver>.*` entries via read-only `git config`
    and return GIT_CONFIG_* overrides neutralizing clean/smudge/process/required so
    `git status` and `git diff` can NEVER execute arbitrary filter commands.
    """
    state_sig = await asyncio.to_thread(_locate_git_config_mtimes_ns, repo_real)
    cache_key = (repo_real, state_sig)
    has_config_mtime = state_sig[0] > 0 or state_sig[1] > 0
    if has_config_mtime:
        with _FILTER_CACHE_LOCK:
            cached = _FILTER_OVERRIDES_CACHE.get(cache_key)
            if cached is not None:
                return cached

    res = await run_git_safe(
        repo_real,
        ["config", "--local", "--includes", "--name-only", "--get-regexp", r"^filter\."],
        timeout=5.0,
        _skip_filter_neutralization=True,
    )
    drivers: set[str] = set()
    if res.ok and res.stdout_bytes:
        for line in res.stdout_text.splitlines():
            key = line.strip()
            if not key.lower().startswith("filter."):
                continue
            rest = key[7:]
            dot_idx = rest.rfind(".")
            if dot_idx > 0:
                driver = rest[:dot_idx]
                if driver:
                    drivers.add(driver)

    overrides: list[tuple[str, str]] = []
    for drv in sorted(drivers):
        overrides.append((f"filter.{drv}.clean", ""))
        overrides.append((f"filter.{drv}.smudge", ""))
        overrides.append((f"filter.{drv}.process", ""))
        overrides.append((f"filter.{drv}.required", "false"))

    if has_config_mtime:
        with _FILTER_CACHE_LOCK:
            if len(_FILTER_OVERRIDES_CACHE) > 64:
                _FILTER_OVERRIDES_CACHE.clear()
            _FILTER_OVERRIDES_CACHE[cache_key] = overrides
    return overrides


@dataclass(frozen=True)
class GitResult:
    ok: bool
    returncode: int
    stdout_bytes: bytes
    stderr: str
    timed_out: bool = False
    truncated_buffer: bool = False

    @property
    def stdout_text(self) -> str:
        return self.stdout_bytes.decode("utf-8", errors="replace")


async def _exec_git_process(
    cmd: list[str],
    cwd: str,
    env: dict[str, str],
    timeout: float,
    max_buffer_bytes: int,
) -> GitResult:
    """Shared async subprocess runner with bounded stream capture and orphan cleanup on timeout/cancel."""
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=cwd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    truncated_buffer = False

    async def _read_stream(stream: asyncio.StreamReader | None, target: list[bytes], cap: int) -> None:
        nonlocal truncated_buffer
        if stream is None:
            return
        total = 0
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                break
            if total < cap:
                take = chunk[: cap - total]
                target.append(take)
                total += len(take)
                if len(take) < len(chunk) and target is stdout_chunks:
                    truncated_buffer = True
            elif target is stdout_chunks:
                truncated_buffer = True

    async def _kill_and_reap() -> None:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        try:
            await proc.wait()
        except BaseException:
            pass

    try:
        await asyncio.wait_for(
            asyncio.gather(
                _read_stream(proc.stdout, stdout_chunks, max_buffer_bytes),
                _read_stream(proc.stderr, stderr_chunks, 1024 * 1024),
                proc.wait(),
            ),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        await _kill_and_reap()
        return GitResult(
            ok=False,
            returncode=-1,
            stdout_bytes=b"".join(stdout_chunks),
            stderr=f"git command timed out after {timeout:.0f}s",
            timed_out=True,
            truncated_buffer=truncated_buffer,
        )
    except asyncio.CancelledError:
        await _kill_and_reap()
        raise

    rc = proc.returncode if proc.returncode is not None else -1
    stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
    return GitResult(
        ok=(rc == 0),
        returncode=rc,
        stdout_bytes=b"".join(stdout_chunks),
        stderr=stderr_text,
        timed_out=False,
        truncated_buffer=truncated_buffer,
    )


async def run_git_safe(
    repo_real: str,
    args: list[str],
    *,
    timeout: float = GIT_TIMEOUT_SEC,
    max_buffer_bytes: int = GIT_MAX_BUFFER_BYTES,
    _skip_filter_neutralization: bool = False,
) -> GitResult:
    """Execute git asynchronously without shell, enforcing anti-RCE flags, timeout, and output cap."""
    git_exe = resolve_git_executable()
    if not git_exe:
        return GitResult(
            ok=False,
            returncode=-1,
            stdout_bytes=b"",
            stderr="git executable not found on system.",
        )

    extra_overrides: list[tuple[str, str]] | None = None
    subcmd = args[0].lower() if args else ""
    if not _skip_filter_neutralization and subcmd not in ("config", "rev-parse", "symbolic-ref", "merge-base", "log"):
        filter_overrides, eol_overrides = await asyncio.gather(
            _get_repo_filter_overrides(repo_real),
            _get_effective_safe_eol_overrides(repo_real),
        )
        merged = [*filter_overrides, *eol_overrides]
        if merged:
            extra_overrides = merged

    cmd = [
        git_exe,
        "--literal-pathspecs",
        "--no-pager",
        "-c",
        "core.quotepath=false",
        *args,
    ]
    return await _exec_git_process(
        cmd,
        cwd=repo_real,
        env=_build_safe_git_env(extra_overrides),
        timeout=timeout,
        max_buffer_bytes=max_buffer_bytes,
    )


def validate_git_ref(ref: str, param_name: str) -> tuple[str, str]:
    """Validate a git ref argument: must not start with '-', no control chars, no whitespace or '..'."""
    if not isinstance(ref, str):
        return "", f"{param_name} must be a string."
    if has_control_chars(ref):
        return "", f"{param_name} contains illegal control characters."
    cleaned = ref.strip()
    if not cleaned:
        return "", ""
    if cleaned.startswith("-"):
        return "", f"{param_name} must not start with '-': {cleaned}"
    if any(ch.isspace() for ch in cleaned):
        return "", f"{param_name} must not contain whitespace: {cleaned}"
    if ".." in cleaned:
        return "", f"{param_name} must be a single ref, not a range ('..'): {cleaned}"
    if cleaned.startswith(":") or "@{" in cleaned:
        return "", f"{param_name} contains disallowed ref syntax: {cleaned}"
    return cleaned, ""


async def is_git_repository(repo_real: str) -> bool:
    res = await run_git_safe(repo_real, ["rev-parse", "--is-inside-work-tree"])
    return res.ok and res.stdout_text.strip().lower() == "true"


async def get_workspace_meta(
    repo_real: str,
    *,
    merge_base_sha: str | None = None,
) -> dict[str, Any]:
    """Return consistent workspace_meta block for get_repo_tree and get_git_changes."""
    root_name = Path(repo_real).name or repo_real
    meta: dict[str, Any] = {
        "root_name": root_name,
        "is_git_repo": False,
        "git_branch": None,
        "head_sha": None,
        "is_dirty": False,
        "dirty_file_count": 0,
    }
    if merge_base_sha:
        meta["merge_base_sha"] = merge_base_sha

    if not await is_git_repository(repo_real):
        return meta

    meta["is_git_repo"] = True

    # Run branch, head sha, and porcelain status concurrently
    branch_res, head_res, status_res = await asyncio.gather(
        run_git_safe(repo_real, ["symbolic-ref", "--quiet", "--short", "HEAD"]),
        run_git_safe(repo_real, ["rev-parse", "--verify", "--quiet", "HEAD"]),
        run_git_safe(repo_real, ["status", "--porcelain=v1", "-z"]),
    )

    if head_res.ok and head_res.stdout_text.strip():
        meta["head_sha"] = head_res.stdout_text.strip()

    if branch_res.ok and branch_res.stdout_text.strip():
        meta["git_branch"] = branch_res.stdout_text.strip()
    elif meta["head_sha"]:
        meta["git_branch"] = "HEAD (detached)"
    else:
        meta["git_branch"] = "(unborn HEAD)"

    if status_res.ok:
        dirty_count = _count_porcelain_z_entries(status_res.stdout_bytes)
        meta["dirty_file_count"] = dirty_count
        meta["is_dirty"] = dirty_count > 0

    return meta


def _count_porcelain_z_entries(raw: bytes) -> int:
    if not raw:
        return 0
    tokens = raw.split(b"\x00")
    count = 0
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        count += 1
        # In porcelain -z, rename/copy entries (R or C in X or Y) consume an extra NUL-delimited path token
        if len(tok) >= 2 and (tok[0:1] in (b"R", b"C") or tok[1:2] in (b"R", b"C")):
            i += 2
        else:
            i += 1
    return count


def _parse_name_status_z(raw: bytes) -> list[dict[str, str]]:
    """Parse `git diff -M --name-status -z` output accurately, including R/C rename pairs."""
    if not raw:
        return []
    tokens = [t.decode("utf-8", errors="replace") for t in raw.split(b"\x00")]
    items: list[dict[str, str]] = []
    i = 0
    n = len(tokens)
    while i < n:
        status_tok = tokens[i]
        if not status_tok:
            i += 1
            continue
        code = status_tok[0].upper()
        if code in ("R", "C"):
            if i + 2 < n:
                old_path = tokens[i + 1]
                new_path = tokens[i + 2]
                items.append({
                    "status": code,
                    "raw_status": status_tok,
                    "path": new_path,
                    "old_path": old_path,
                })
                i += 3
            else:
                break
        else:
            if i + 1 < n:
                path = tokens[i + 1]
                items.append({
                    "status": code,
                    "raw_status": status_tok,
                    "path": path,
                    "old_path": "",
                })
                i += 2
            else:
                break
    return items


def _parse_numstat_z(raw: bytes) -> dict[str, tuple[int | None, int | None]]:
    """
    Parse `git diff -M --numstat -z` output into {path: (additions, deletions)}.
    Handles both regular `<add>\t<del>\t<path>\0` and rename `<add>\t<del>\t\0<old>\0<new>\0`.
    Binary entries have `-` for add/del -> (None, None).
    """
    if not raw:
        return {}
    tokens = [t.decode("utf-8", errors="replace") for t in raw.split(b"\x00")]
    stats: dict[str, tuple[int | None, int | None]] = {}
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        parts = tok.split("\t", 2)
        if len(parts) < 3:
            i += 1
            continue
        add_s, del_s, path_s = parts
        add_n = None if add_s == "-" else _safe_int(add_s)
        del_n = None if del_s == "-" else _safe_int(del_s)
        if path_s == "":
            # Rename/copy entry: next two NUL-separated tokens are old_path, new_path
            if i + 2 < n:
                new_path = tokens[i + 2]
                stats[new_path] = (add_n, del_n)
                i += 3
            else:
                break
        else:
            stats[path_s] = (add_n, del_n)
            i += 1
    return stats


def _safe_int(s: str) -> int:
    try:
        return int(s)
    except ValueError:
        return 0


def _count_untracked_file_lines_sync(repo_real: str, rel_posix: str) -> tuple[int | None, str]:
    """Count lines in an untracked file safely; skip line count if >1MB or binary."""
    try:
        vp = validate_path(repo_real, rel_posix, allow_missing=False, allow_dir=False)
    except PathValidationError as exc:
        return None, exc.code
    if vp.size > MAX_FILE_SIZE_BYTES:
        return None, "file_too_large"
    try:
        if is_binary_file(vp.real_path):
            return None, "binary_file"
        with open(vp.real_path, "rb") as fh:
            data = fh.read(MAX_FILE_SIZE_BYTES + 1)
        if len(data) > MAX_FILE_SIZE_BYTES:
            return None, "file_too_large"
        if data.startswith(b"\xef\xbb\xbf"):
            data = data[3:]
        if not data:
            return 0, ""
        text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        return len(lines), ""
    except OSError:
        return None, "read_error"


async def _resolve_diff_context(
    repo_real: str,
    base_ref: str,
    head_ref: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """
    Resolve comparison mode for get_git_changes and get_git_diff.
    Returns (context_dict, error_dict).
    Modes:
    1. Neither base_ref nor head_ref -> HEAD vs working tree (+ untracked)
    2. Only base_ref -> merge-base(base_ref, HEAD) vs working tree (+ untracked + commits)
    3. Both base_ref and head_ref -> base_ref...head_ref (no untracked, commits base_ref..head_ref, disk_aligned check)
    """
    clean_base, err_b = validate_git_ref(base_ref, "base_ref")
    if err_b:
        return None, {"ok": False, "error_code": "invalid_git_ref", "error": err_b}
    clean_head, err_h = validate_git_ref(head_ref, "head_ref")
    if err_h:
        return None, {"ok": False, "error_code": "invalid_git_ref", "error": err_h}

    if clean_head and not clean_base:
        return None, {
            "ok": False,
            "error_code": "invalid_arguments",
            "error": "head_ref cannot be specified without base_ref.",
        }

    if not await is_git_repository(repo_real):
        return None, {"ok": False, "error_code": "not_a_git_repository", "error": "Target directory is not a Git repository."}

    # Check if HEAD exists (handles unborn HEAD)
    head_check = await run_git_safe(repo_real, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
    has_head = head_check.ok and bool(head_check.stdout_text.strip())
    head_sha = head_check.stdout_text.strip() if has_head else None

    if not clean_base and not clean_head:
        diff_target = "HEAD" if has_head else EMPTY_TREE_SHA
        return {
            "mode": "working_tree",
            "diff_args": [diff_target],
            "old_ref": "HEAD" if has_head else None,
            "new_ref": None,
            "include_untracked": True,
            "commits_range": None,
            "merge_base_sha": None,
            "disk_aligned": True,
            "alignment_warning": None,
            "unborn_head": not has_head,
        }, None

    if clean_base and not clean_head:
        if not has_head:
            return None, {
                "ok": False,
                "error_code": "unborn_head",
                "error": "Repository has no commits yet (unborn HEAD); cannot compute merge-base.",
            }
        # Verify base_ref resolves
        base_ver = await run_git_safe(repo_real, ["rev-parse", "--verify", "--quiet", f"{clean_base}^{{commit}}"])
        if not base_ver.ok:
            return None, {
                "ok": False,
                "error_code": "unknown_git_ref",
                "error": f"Cannot resolve base_ref '{clean_base}': {base_ver.stderr or 'ref not found'}",
            }
        mb_res = await run_git_safe(repo_real, ["merge-base", clean_base, "HEAD"])
        if not mb_res.ok or not mb_res.stdout_text.strip():
            return None, {
                "ok": False,
                "error_code": "no_merge_base",
                "error": f"Cannot find merge-base between '{clean_base}' and HEAD (possible shallow clone or unrelated histories).",
            }
        mb_sha = mb_res.stdout_text.strip()
        return {
            "mode": "base_to_working_tree",
            "diff_args": [mb_sha],
            "old_ref": mb_sha,
            "new_ref": None,
            "include_untracked": True,
            "commits_range": f"{mb_sha}..HEAD",
            "merge_base_sha": mb_sha,
            "disk_aligned": True,
            "alignment_warning": None,
            "unborn_head": False,
        }, None

    # Both base_ref and head_ref provided
    base_ver, head_ver, status_res = await asyncio.gather(
        run_git_safe(repo_real, ["rev-parse", "--verify", "--quiet", f"{clean_base}^{{commit}}"]),
        run_git_safe(repo_real, ["rev-parse", "--verify", "--quiet", f"{clean_head}^{{commit}}"]),
        run_git_safe(repo_real, ["status", "--porcelain=v1", "-z"]),
    )
    if not base_ver.ok:
        return None, {
            "ok": False,
            "error_code": "unknown_git_ref",
            "error": f"Cannot resolve base_ref '{clean_base}': {base_ver.stderr or 'ref not found'}",
        }
    if not head_ver.ok:
        return None, {
            "ok": False,
            "error_code": "unknown_git_ref",
            "error": f"Cannot resolve head_ref '{clean_head}': {head_ver.stderr or 'ref not found'}",
        }

    head_ref_sha = head_ver.stdout_text.strip()
    mb_res = await run_git_safe(repo_real, ["merge-base", clean_base, clean_head])
    if not mb_res.ok or not mb_res.stdout_text.strip():
        return None, {
            "ok": False,
            "error_code": "no_merge_base",
            "error": f"Cannot find merge-base between '{clean_base}' and '{clean_head}' (possible shallow clone or unrelated histories).",
        }
    mb_sha = mb_res.stdout_text.strip()

    is_dirty = status_res.ok and _count_porcelain_z_entries(status_res.stdout_bytes) > 0
    same_commit = (head_sha is not None and head_ref_sha == head_sha)
    disk_aligned = same_commit and (not is_dirty)
    warning: str | None = None
    if not disk_aligned:
        reasons: list[str] = []
        if not same_commit:
            reasons.append(f"head_ref '{clean_head}' ({head_ref_sha[:10]}) differs from local HEAD ({(head_sha or 'none')[:10]})")
        if is_dirty:
            reasons.append("local working tree has uncommitted modifications")
        warning = (
            "Local disk is NOT aligned with head_ref (" + "; ".join(reasons)
            + "). Files read via read_file_slices or get_file_outline reflect local disk, not head_ref."
        )

    return {
        "mode": "three_dot_history",
        "diff_args": [f"{clean_base}...{clean_head}"],
        "old_ref": mb_sha,
        "new_ref": clean_head,
        "include_untracked": False,
        "commits_range": f"{clean_base}..{clean_head}",
        "merge_base_sha": mb_sha,
        "disk_aligned": disk_aligned,
        "alignment_warning": warning,
        "unborn_head": not has_head,
    }, None


async def get_git_changes_service(
    repo_real: str,
    *,
    base_ref: str = "",
    head_ref: str = "",
    max_untracked: int = 100,
    max_answer_chars: int = 20000,
) -> dict[str, Any]:
    """Build compact git change index with stats, commits, untracked files, and workspace_meta."""
    budget = clamp_max_answer_chars(max_answer_chars)
    max_untracked_clamped = max(0, min(int(max_untracked), 500))

    ctx, err = await _resolve_diff_context(repo_real, base_ref, head_ref)
    if err is not None:
        return err
    assert ctx is not None

    diff_args: list[str] = ctx["diff_args"]
    # Run metadata, name-status, numstat, optional commits, optional untracked in parallel
    coros: list[Any] = [
        get_workspace_meta(repo_real, merge_base_sha=ctx["merge_base_sha"]),
        run_git_safe(repo_real, ["diff", "-M", "--no-ext-diff", "--no-textconv", "--name-status", "-z", *diff_args]),
        run_git_safe(repo_real, ["diff", "-M", "--no-ext-diff", "--no-textconv", "--numstat", "-z", *diff_args]),
    ]
    if ctx["commits_range"]:
        coros.append(
            run_git_safe(
                repo_real,
                ["log", "--no-decorate", f"-n{MAX_COMMITS_SUMMARY}", "--format=%h %s", ctx["commits_range"]],
            )
        )
    else:
        coros.append(asyncio.sleep(0, result=None))

    if ctx["include_untracked"]:
        coros.append(run_git_safe(repo_real, ["ls-files", "--others", "--exclude-standard", "-z"]))
    else:
        coros.append(asyncio.sleep(0, result=None))

    workspace_meta, ns_res, num_res, log_res, untracked_res = await asyncio.gather(*coros)

    if not ns_res.ok:
        return {"ok": False, "error_code": "git_diff_failed", "error": ns_res.stderr or "git diff --name-status failed"}
    if not num_res.ok:
        return {"ok": False, "error_code": "git_diff_failed", "error": num_res.stderr or "git diff --numstat failed"}

    ns_items = _parse_name_status_z(ns_res.stdout_bytes)
    num_map = _parse_numstat_z(num_res.stdout_bytes)

    changed_files: list[dict[str, Any]] = []
    omitted_from_diff: list[dict[str, Any]] = []
    total_additions = 0
    total_deletions = 0

    for item in ns_items:
        rel_path = item["path"]
        status = item["status"]
        old_path = item["old_path"]
        add_n, del_n = num_map.get(rel_path, (0, 0))
        is_bin = add_n is None or del_n is None
        if add_n is not None:
            total_additions += add_n
        if del_n is not None:
            total_deletions += del_n

        entry: dict[str, Any] = {
            "status": status,
            "path": rel_path,
            "additions": add_n,
            "deletions": del_n,
        }
        if old_path:
            entry["old_path"] = old_path
        if is_bin:
            entry["is_binary"] = True

        if is_sensitive_file(rel_path) or (old_path and is_sensitive_file(old_path)):
            entry["reason"] = "blocked_sensitive_file"
            omitted_from_diff.append(entry)
        elif is_path_in_forced_ignored_dir(rel_path):
            entry["reason"] = "ignored_directory"
            omitted_from_diff.append(entry)
        elif is_forced_ignored_file(rel_path):
            entry["reason"] = "ignored_lock_or_generated_file"
            omitted_from_diff.append(entry)
        else:
            changed_files.append(entry)

    # Deterministic sorting
    changed_files.sort(key=lambda x: (x["path"].lower(), x["path"]))
    omitted_from_diff.sort(key=lambda x: (x["path"].lower(), x["path"]))

    # Commits (truncate overly long subjects so tight budgets stay bounded)
    raw_commits: list[str] = []
    if log_res is not None and log_res.ok:
        for line in log_res.stdout_text.splitlines():
            s = line.strip()
            if s:
                if len(s) > MAX_COMMIT_LINE_CHARS:
                    s = s[: MAX_COMMIT_LINE_CHARS - 3] + "..."
                raw_commits.append(s)
                if len(raw_commits) >= MAX_COMMITS_SUMMARY:
                    break

    # Untracked files filtered through unified ignore rules (off event loop)
    untracked_files: list[dict[str, Any]] = []
    omitted_untracked: list[dict[str, Any]] = []
    untracked_total = 0
    untracked_truncated = False
    if untracked_res is not None and untracked_res.ok and untracked_res.stdout_bytes:
        raw_untracked_bytes = untracked_res.stdout_bytes

        def _filter_and_count_untracked() -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, bool]:
            matcher = RepoIgnoreMatcher(repo_real)
            raw_untracked = [
                t.decode("utf-8", errors="replace")
                for t in raw_untracked_bytes.split(b"\x00")
                if t
            ]
            filtered_u: list[str] = []
            omitted_u: list[dict[str, Any]] = []
            for u_rel in raw_untracked:
                ignored, reason = matcher.should_ignore_file(u_rel, include_gitignore=True)
                if not ignored:
                    filtered_u.append(u_rel)
                elif reason == "ignored_lock_or_binary_file":
                    omitted_u.append({
                        "status": "?",
                        "path": u_rel,
                        "reason": "ignored_lock_or_generated_file",
                    })
            filtered_u.sort(key=lambda p: (p.lower(), p))
            omitted_u.sort(key=lambda x: (x["path"].lower(), x["path"]))
            u_total = len(filtered_u)
            u_trunc = u_total > max_untracked_clamped
            if u_trunc:
                filtered_u = filtered_u[:max_untracked_clamped]
            counted: list[dict[str, Any]] = []
            for rel_p in filtered_u:
                line_cnt, skip_reason = _count_untracked_file_lines_sync(repo_real, rel_p)
                rec: dict[str, Any] = {"path": rel_p, "lines": line_cnt}
                if skip_reason:
                    rec["line_count_skipped"] = skip_reason
                counted.append(rec)
            return counted, omitted_u, u_total, u_trunc

        untracked_files, omitted_untracked, untracked_total, untracked_truncated = await asyncio.to_thread(
            _filter_and_count_untracked
        )

    # Tracked omitted files stay in omitted_from_diff; untracked lock/binary omissions do NOT inflate total_changed_files
    tracked_omitted_count = len(omitted_from_diff)
    combined_omitted_diff = sorted(
        [*omitted_from_diff, *omitted_untracked],
        key=lambda x: (x["path"].lower(), x["path"]),
    )

    # Budget-aware serialization: trim commits/omitted_from_diff/changed_files/untracked_files/omitted_items strictly within budget
    omitted_items: list[dict[str, Any]] = []
    omitted_from_diff_kept: list[dict[str, Any]] = []
    commits_kept: list[str] = []
    summary: dict[str, Any] = {
        "total_changed_files": len(changed_files) + tracked_omitted_count,
        "reviewable_changed_files": len(changed_files),
        "omitted_from_diff_count": len(combined_omitted_diff),
        "total_additions": total_additions,
        "total_deletions": total_deletions,
        "untracked_total": untracked_total,
        "untracked_truncated": untracked_truncated,
    }

    result: dict[str, Any] = {
        "ok": True,
        "mode": ctx["mode"],
        "workspace_meta": workspace_meta,
        "summary": summary,
        "disk_aligned": ctx["disk_aligned"],
        "commits": commits_kept,
        "changed_files": [],
        "untracked_files": [],
        "omitted_from_diff": omitted_from_diff_kept,
        "omitted_items": omitted_items,
        "truncated": False,
    }
    if ctx["alignment_warning"]:
        result["alignment_warning"] = ctx["alignment_warning"]

    used = len(json.dumps(result, ensure_ascii=False)) + 48

    # Dynamically budget commits (at most 25% of remaining budget so file index always has priority)
    commits_budget = max(0, (budget - used) // 4)
    c_used = 0
    commits_omitted = 0
    for c_line in raw_commits:
        c_cost = len(json.dumps(c_line, ensure_ascii=False)) + 2
        if c_used + c_cost <= commits_budget and used + c_cost <= budget - 32:
            commits_kept.append(c_line)
            c_used += c_cost
            used += c_cost
        else:
            commits_omitted += 1
            result["truncated"] = True
    if commits_omitted > 0:
        summary["commits_omitted_count"] = commits_omitted
        used += 32

    # Reserve up to 20% of remaining budget for omitted_from_diff summaries
    omitted_diff_budget = max(0, (budget - used) // 5)
    od_used = 0
    for od in combined_omitted_diff[:50]:
        od_cost = len(json.dumps(od, ensure_ascii=False)) + 2
        if od_used + od_cost <= omitted_diff_budget and used + od_cost <= budget - 32:
            omitted_from_diff_kept.append(od)
            od_used += od_cost
            used += od_cost
        else:
            result["truncated"] = True
            break

    # Reserve small buffer for omitted_items overflow counter
    omitted_overflow = 0
    for item in changed_files:
        item_cost = len(json.dumps(item, ensure_ascii=False)) + 2
        if used + item_cost <= budget - 48:
            result["changed_files"].append(item)
            used += item_cost
        else:
            omit_rec = {"type": "changed_file", "path": item["path"], "reason": "budget_exceeded"}
            omit_cost = len(json.dumps(omit_rec, ensure_ascii=False)) + 2
            if used + omit_cost <= budget - 40:
                omitted_items.append(omit_rec)
                used += omit_cost
            else:
                omitted_overflow += 1
            result["truncated"] = True

    for item in untracked_files:
        item_cost = len(json.dumps(item, ensure_ascii=False)) + 2
        if used + item_cost <= budget - 48:
            result["untracked_files"].append(item)
            used += item_cost
        else:
            omit_rec = {"type": "untracked_file", "path": item["path"], "reason": "budget_exceeded"}
            omit_cost = len(json.dumps(omit_rec, ensure_ascii=False)) + 2
            if used + omit_cost <= budget - 40:
                omitted_items.append(omit_rec)
                used += omit_cost
            else:
                omitted_overflow += 1
            result["truncated"] = True

    if omitted_overflow > 0:
        summary["omitted_items_truncated_count"] = omitted_overflow

    return result


@dataclass
class _AnnotatedDiffLine:
    text: str
    file_headers: list[str]
    hunk_header: str
    is_file_start: bool
    is_hunk_start: bool


def _extract_diff_paths(diff_git_line: str) -> tuple[str, str]:
    """Best-effort extract (a_path, b_path) from `diff --git a/... b/...`."""
    rest = diff_git_line[len("diff --git ") :]
    if rest.startswith("a/"):
        marker = " b/"
        idx = rest.find(marker)
        if idx != -1:
            return rest[2:idx], rest[idx + len(marker) :]
    return "", ""


def _redact_line_with_pem_spans(
    raw_content: str,
    line_no: int,
    spans: list[tuple[int, int, int, int]],
    emitted_spans: set[tuple[str, int]],
    side_tag: str,
) -> tuple[str, int, bool]:
    """
    Redact a single diff line body using full-file PEM spans when `line_no` overlaps a PEM block.
    Returns (redacted_content, redactions_added, was_pem_line).
    """
    if not spans or line_no <= 0:
        red, cnt = redact_secrets(raw_content)
        return red, cnt, False

    overlapping = [
        (s_idx, ps, pe, scol, ecol)
        for s_idx, (ps, pe, scol, ecol) in enumerate(spans)
        if ps <= line_no <= pe
    ]
    if not overlapping:
        red, cnt = redact_secrets(raw_content)
        return red, cnt, False

    if all(ps == line_no and pe == line_no for _s, ps, pe, _sc, _ec in overlapping):
        red, cnt = redact_secrets(raw_content)
        return red, cnt, True

    intervals: list[tuple[int, int, int]] = []
    for s_idx, ps, pe, scol, ecol in overlapping:
        c_start = scol if line_no == ps else 0
        c_end = ecol if line_no == pe else len(raw_content)
        c_start = max(0, min(c_start, len(raw_content)))
        c_end = max(c_start, min(c_end, len(raw_content)))
        intervals.append((c_start, c_end, s_idx))
    intervals.sort(key=lambda t: (t[0], t[1]))

    parts: list[str] = []
    cursor = 0
    cnt = 0
    for c_start, c_end, s_idx in intervals:
        if c_start > cursor:
            seg_red, seg_cnt = redact_secrets(raw_content[cursor:c_start])
            cnt += seg_cnt
            parts.append(seg_red)
        key = (side_tag, s_idx)
        if key not in emitted_spans:
            emitted_spans.add(key)
            cnt += 1
        parts.append(REDACTED_PLACEHOLDER)
        cursor = max(cursor, c_end)

    if cursor < len(raw_content):
        tail_red, tail_cnt = redact_secrets(raw_content[cursor:])
        cnt += tail_cnt
        parts.append(tail_red)

    return "".join(parts), cnt, True


def _line_in_pem_spans(line_no: int, spans: list[tuple[int, int, int, int]]) -> bool:
    if not spans or line_no <= 0:
        return False
    return any(ps <= line_no <= pe for ps, pe, _sc, _ec in spans)


def _annotate_and_redact_unified_diff(
    raw_diff: str,
    *,
    old_pem_map: dict[str, list[tuple[int, int, int, int]]] | None = None,
    new_pem_map: dict[str, list[tuple[int, int, int, int]]] | None = None,
) -> tuple[list[_AnnotatedDiffLine], int, int]:
    """
    Annotate every unified diff line with 1-based old->new line numbers, redact secrets
    WITH full-file old/new PEM line-span awareness BEFORE truncating long lines,
    and preserve clean hunk-scoped redaction (no cross-hunk swallowing).
    Returns (annotated_lines, total_redacted, truncated_long_lines).
    """
    if not raw_diff:
        return [], 0, 0

    old_pem_map = old_pem_map or {}
    new_pem_map = new_pem_map or {}

    raw_lines = raw_diff.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()

    # Pass 1: annotate line numbers & apply full-file PEM + inline secret redaction BEFORE truncating long lines
    # Group by (file_section -> hunks) so fallback multiline PEM redaction stays strictly hunk-scoped (never crosses @@)
    final_lines: list[_AnnotatedDiffLine] = []
    cur_hunk_items: list[_AnnotatedDiffLine] = []
    cur_file_headers: list[str] = []
    cur_hunk_header = ""
    cur_old_path = ""
    cur_new_path = ""
    old_ln = 0
    new_ln = 0
    in_hunk = False
    total_redacted = 0
    truncated_long_lines = 0
    file_emitted_pem: set[tuple[str, int]] = set()

    def _flush_hunk() -> None:
        nonlocal cur_hunk_items, total_redacted
        if not cur_hunk_items:
            return
        # Hunk-scoped fallback for any multiline PEM where full-file spans were unavailable
        if any("PRIVATE KEY" in it.text for it in cur_hunk_items):
            joined = "\n".join(it.text for it in cur_hunk_items)
            red_joined, cnt = redact_secrets(joined)
            if cnt > 0:
                total_redacted += cnt
                fh = cur_hunk_items[0].file_headers
                hh = cur_hunk_items[0].hunk_header
                for rline in red_joined.split("\n"):
                    final_lines.append(_AnnotatedDiffLine(rline, list(fh), hh, False, False))
                cur_hunk_items = []
                return
        final_lines.extend(cur_hunk_items)
        cur_hunk_items = []

    for line in raw_lines:
        if line.startswith("diff --git "):
            _flush_hunk()
            cur_old_path, cur_new_path = _extract_diff_paths(line)
            cur_file_headers = [line]
            cur_hunk_header = ""
            in_hunk = False
            file_emitted_pem = set()
            final_lines.append(_AnnotatedDiffLine(line, list(cur_file_headers), "", True, False))
            continue

        if not in_hunk and (
            line.startswith("index ")
            or line.startswith("--- ")
            or line.startswith("+++ ")
            or line.startswith("old mode ")
            or line.startswith("new mode ")
            or line.startswith("new file mode ")
            or line.startswith("deleted file mode ")
            or line.startswith("similarity index ")
            or line.startswith("rename from ")
            or line.startswith("rename to ")
            or line.startswith("copy from ")
            or line.startswith("copy to ")
            or line.startswith("Binary files ")
        ):
            if line.startswith("rename from "):
                cur_old_path = line[len("rename from ") :]
            elif line.startswith("rename to "):
                cur_new_path = line[len("rename to ") :]
            elif line.startswith("--- a/"):
                cur_old_path = line[len("--- a/") :]
            elif line.startswith("+++ b/"):
                cur_new_path = line[len("+++ b/") :]
            # Snapshot headers BEFORE appending `line` so paging onto `---`/`+++` never duplicates it
            headers_before = list(cur_file_headers)
            if line.startswith(("--- ", "+++ ", "rename from ", "rename to ")):
                cur_file_headers.append(line)
            final_lines.append(_AnnotatedDiffLine(line, headers_before, "", False, False))
            continue

        m = _HUNK_HEADER_RE.match(line)
        if m:
            _flush_hunk()
            old_ln = int(m.group(2))
            new_ln = int(m.group(4))
            hunk_prefix = m.group(1)
            hunk_tail = m.group(6)
            old_spans = old_pem_map.get(cur_old_path, [])
            new_spans = new_pem_map.get(cur_new_path, [])
            if hunk_tail:
                # Redact hunk trailing context if hunk starts in/near a PEM block or contains secrets
                starts_in_pem = (
                    _line_in_pem_spans(old_ln, old_spans)
                    or _line_in_pem_spans(max(1, old_ln - 1), old_spans)
                    or _line_in_pem_spans(new_ln, new_spans)
                    or _line_in_pem_spans(max(1, new_ln - 1), new_spans)
                )
                if starts_in_pem:
                    hunk_tail = f" {REDACTED_PLACEHOLDER}"
                    total_redacted += 1
                else:
                    red_tail, t_cnt = redact_secrets(hunk_tail)
                    total_redacted += t_cnt
                    hunk_tail = red_tail
            cur_hunk_header = hunk_prefix + hunk_tail
            in_hunk = True
            final_lines.append(_AnnotatedDiffLine(cur_hunk_header, list(cur_file_headers), cur_hunk_header, False, True))
            continue

        if in_hunk:
            old_spans = old_pem_map.get(cur_old_path, [])
            new_spans = new_pem_map.get(cur_new_path, [])
            if line.startswith("+"):
                body_raw = line[1:]
                body_red, cnt, _ = _redact_line_with_pem_spans(body_raw, new_ln, new_spans, file_emitted_pem, "new")
                total_redacted += cnt
                display_body, was_long = truncate_long_line(body_red)
                if was_long:
                    truncated_long_lines += 1
                annotated = f"    ->{new_ln:<4} | +{display_body}"
                new_ln += 1
            elif line.startswith("-"):
                body_raw = line[1:]
                body_red, cnt, _ = _redact_line_with_pem_spans(body_raw, old_ln, old_spans, file_emitted_pem, "old")
                total_redacted += cnt
                display_body, was_long = truncate_long_line(body_red)
                if was_long:
                    truncated_long_lines += 1
                annotated = f"{old_ln:>4}->     | -{display_body}"
                old_ln += 1
            elif line.startswith(" "):
                body_raw = line[1:]
                if _line_in_pem_spans(new_ln, new_spans):
                    body_red, cnt, _ = _redact_line_with_pem_spans(body_raw, new_ln, new_spans, file_emitted_pem, "new")
                elif _line_in_pem_spans(old_ln, old_spans):
                    body_red, cnt, _ = _redact_line_with_pem_spans(body_raw, old_ln, old_spans, file_emitted_pem, "old")
                else:
                    body_red, cnt = redact_secrets(body_raw)
                total_redacted += cnt
                display_body, was_long = truncate_long_line(body_red)
                if was_long:
                    truncated_long_lines += 1
                annotated = f"{old_ln:>4}->{new_ln:<4} |  {display_body}"
                old_ln += 1
                new_ln += 1
            elif line.startswith("\\"):
                annotated = f"          | {line}"
            else:
                body_red, cnt = redact_secrets(line)
                total_redacted += cnt
                display_body, was_long = truncate_long_line(body_red)
                if was_long:
                    truncated_long_lines += 1
                annotated = f"          | {display_body}"
            cur_hunk_items.append(_AnnotatedDiffLine(annotated, list(cur_file_headers), cur_hunk_header, False, False))
        else:
            body_red, cnt = redact_secrets(line)
            total_redacted += cnt
            display_body, was_long = truncate_long_line(body_red)
            if was_long:
                truncated_long_lines += 1
            final_lines.append(_AnnotatedDiffLine(display_body, list(cur_file_headers), cur_hunk_header, False, False))

    _flush_hunk()
    return final_lines, total_redacted, truncated_long_lines


async def _load_pem_spans_for_file(repo_real: str, rel_posix: str, ref: str | None) -> list[tuple[int, int, int, int]]:
    """Load full-file PEM line spans either from local disk (ref is None) or from a git commit ref."""
    if not rel_posix or is_sensitive_file(rel_posix) or is_in_git_dir(rel_posix):
        return []
    if ref is None:
        def _read_disk() -> list[tuple[int, int, int, int]]:
            try:
                vp = validate_path(repo_real, rel_posix, allow_missing=False, allow_dir=False)
                content = read_text_file_safe(vp)
                return find_pem_line_spans(content.text)
            except (PathValidationError, FileReadError, OSError):
                return []

        return await asyncio.to_thread(_read_disk)

    res = await run_git_safe(
        repo_real,
        ["show", f"{ref}:{rel_posix}"],
        timeout=5.0,
        max_buffer_bytes=MAX_FILE_SIZE_BYTES + 1,
    )
    if not res.ok or res.truncated_buffer or len(res.stdout_bytes) > MAX_FILE_SIZE_BYTES:
        return []
    if b"\x00" in res.stdout_bytes[:8192]:
        return []
    raw = res.stdout_bytes
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    return find_pem_line_spans(text)


async def get_git_diff_service(
    repo_real: str,
    *,
    file_paths: list[str],
    base_ref: str = "",
    head_ref: str = "",
    context_lines: int = 2,
    ignore_whitespace: bool = False,
    offset_lines: int = 0,
    max_lines: int = DEFAULT_DIFF_LINES,
    max_answer_chars: int = 20000,
) -> dict[str, Any]:
    """Return annotated, secret-redacted, paginated git diff for 1-10 requested file paths."""
    if not isinstance(file_paths, list) or len(file_paths) == 0:
        return {"ok": False, "error_code": "invalid_arguments", "error": "file_paths must be a non-empty list of 1-10 paths."}
    if len(file_paths) > 10:
        return {"ok": False, "error_code": "invalid_arguments", "error": "file_paths accepts at most 10 paths per call."}

    ctx, err = await _resolve_diff_context(repo_real, base_ref, head_ref)
    if err is not None:
        return err
    assert ctx is not None

    budget = clamp_max_answer_chars(max_answer_chars)
    ctx_lines = max(0, min(int(context_lines), 10))
    offset = max(0, int(offset_lines))
    max_lines_clamped = max(1, min(int(max_lines), HARD_MAX_DIFF_LINES))

    diff_args: list[str] = ctx["diff_args"]
    is_historical_only = ctx["mode"] == "three_dot_history"

    # Fetch untracked set (if working-tree comparison) and rename map concurrently
    untracked_coro = (
        run_git_safe(repo_real, ["ls-files", "--others", "--exclude-standard", "-z"])
        if ctx["include_untracked"]
        else asyncio.sleep(0, result=None)
    )
    ns_args = ["diff", "-M", "--no-ext-diff", "--no-textconv", "--name-status", "-z"]
    if ignore_whitespace:
        ns_args.append("-w")
    ns_args.extend(diff_args)
    ns_coro = run_git_safe(repo_real, ns_args)
    untracked_res, ns_res = await asyncio.gather(untracked_coro, ns_coro)

    untracked_set: set[str] = set()
    if untracked_res is not None and untracked_res.ok and untracked_res.stdout_bytes:
        untracked_set = {
            t.decode("utf-8", errors="replace")
            for t in untracked_res.stdout_bytes.split(b"\x00")
            if t
        }

    ns_items = _parse_name_status_z(ns_res.stdout_bytes) if ns_res.ok else []
    changed_paths_in_diff: set[str] = set()
    rename_new_to_old: dict[str, str] = {}
    rename_old_to_new: dict[str, str] = {}
    for item in ns_items:
        p = item["path"]
        changed_paths_in_diff.add(p)
        if item["old_path"]:
            old_p = item["old_path"]
            changed_paths_in_diff.add(old_p)
            rename_new_to_old[p] = old_p
            rename_old_to_new[old_p] = p

    # Pre-validate requested paths off event loop WITHOUT wrongly rejecting deleted/historical files
    def _prevalidate_paths() -> tuple[list[str], list[dict[str, str]]]:
        skipped: list[dict[str, str]] = []
        valid: list[str] = []
        seen: set[str] = set()

        for raw_p in file_paths:
            try:
                vp = validate_path(
                    repo_real,
                    raw_p,
                    allow_missing=True,
                    allow_dir=is_historical_only,
                )
            except PathValidationError as exc:
                skipped.append({"path": str(raw_p), "reason": exc.code, "detail": exc.message})
                continue

            rel_posix = vp.rel_posix
            if not rel_posix:
                skipped.append({"path": str(raw_p), "reason": "invalid_path"})
                continue

            # Check BOTH this path and any rename-paired path against sensitive/ignored rules
            paired_paths = [p for p in (rename_new_to_old.get(rel_posix), rename_old_to_new.get(rel_posix)) if p]
            all_related = [rel_posix, *paired_paths]

            if any(is_in_git_dir(p) for p in all_related):
                skipped.append({"path": rel_posix, "reason": "ignored_git_dir"})
                continue

            if any(is_sensitive_file(p) for p in all_related):
                skipped.append({"path": rel_posix, "reason": "blocked_sensitive_file"})
                continue

            if any(is_path_in_forced_ignored_dir(p) for p in all_related):
                skipped.append({"path": rel_posix, "reason": "excluded_forced_ignored_dir"})
                continue

            if any(is_forced_ignored_file(p) for p in all_related):
                skipped.append({"path": rel_posix, "reason": "excluded_lock_or_generated_file"})
                continue

            # Only check working-tree local disk attributes when comparing against local disk
            if not is_historical_only and vp.exists:
                if not vp.is_file:
                    skipped.append({"path": rel_posix, "reason": "not_a_regular_file"})
                    continue
                if ctx["include_untracked"] and rel_posix in untracked_set:
                    skipped.append({"path": rel_posix, "reason": "untracked_use_read_file_slices"})
                    continue
                if vp.size > MAX_FILE_SIZE_BYTES:
                    skipped.append({"path": rel_posix, "reason": "file_too_large"})
                    continue
                try:
                    if is_binary_file(vp.real_path):
                        skipped.append({"path": rel_posix, "reason": "binary_file"})
                        continue
                except OSError as exc:
                    skipped.append({"path": rel_posix, "reason": "read_error", "detail": str(exc)})
                    continue

            if rel_posix not in seen:
                seen.add(rel_posix)
                valid.append(rel_posix)
        return valid, skipped

    requested_valid, skipped_files = await asyncio.to_thread(_prevalidate_paths)

    if not requested_valid:
        resp: dict[str, Any] = {
            "ok": True,
            "mode": ctx["mode"],
            "disk_aligned": ctx["disk_aligned"],
            "diff": "",
            "total_lines": 0,
            "returned_range": {"start_line": offset, "end_line": offset, "count": 0},
            "has_more": False,
            "next_offset": None,
            "truncated": False,
            "truncated_long_lines": 0,
            "redacted_secrets_count": 0,
            "skipped_files": skipped_files,
        }
        if ctx["alignment_warning"]:
            resp["alignment_warning"] = ctx["alignment_warning"]
        return resp

    # Build pathspecs with rename fidelity (all paired paths were already cleared above)
    pathspecs: list[str] = []
    seen_ps: set[str] = set()
    for rel_p in requested_valid:
        if rel_p not in seen_ps:
            seen_ps.add(rel_p)
            pathspecs.append(rel_p)
        paired_old = rename_new_to_old.get(rel_p)
        if paired_old and paired_old not in seen_ps:
            seen_ps.add(paired_old)
            pathspecs.append(paired_old)
        paired_new = rename_old_to_new.get(rel_p)
        if paired_new and paired_new not in seen_ps:
            seen_ps.add(paired_new)
            pathspecs.append(paired_new)

    cmd_args = [
        "diff",
        "-M",
        "--no-ext-diff",
        "--no-textconv",
        f"-U{ctx_lines}",
    ]
    if ignore_whitespace:
        cmd_args.append("-w")
    cmd_args.extend(diff_args)
    cmd_args.append("--")
    cmd_args.extend(pathspecs)

    # Fetch diff and full-file old/new PEM spans concurrently
    old_ref: str | None = ctx.get("old_ref")
    new_ref: str | None = ctx.get("new_ref")
    active_paths = [p for p in pathspecs if p in changed_paths_in_diff]

    async def _load_pem_maps() -> tuple[dict[str, list[tuple[int, int, int, int]]], dict[str, list[tuple[int, int, int, int]]]]:
        if not active_paths:
            return {}, {}
        old_tasks = [
            _load_pem_spans_for_file(repo_real, p, old_ref) if old_ref is not None else asyncio.sleep(0, result=[])
            for p in active_paths
        ]
        new_tasks = [_load_pem_spans_for_file(repo_real, p, new_ref) for p in active_paths]
        old_res, new_res = await asyncio.gather(asyncio.gather(*old_tasks), asyncio.gather(*new_tasks))
        old_map = {p: spans for p, spans in zip(active_paths, old_res) if spans}
        new_map = {p: spans for p, spans in zip(active_paths, new_res) if spans}
        return old_map, new_map

    diff_res, (old_pem_map, new_pem_map) = await asyncio.gather(
        run_git_safe(repo_real, cmd_args),
        _load_pem_maps(),
    )
    if not diff_res.ok:
        return {
            "ok": False,
            "error_code": "git_diff_failed",
            "error": diff_res.stderr or "git diff failed",
            "skipped_files": skipped_files,
        }

    # Check which requested files actually had diff output
    for rel_p in requested_valid:
        if rel_p not in changed_paths_in_diff:
            skipped_files.append({"path": rel_p, "reason": "not_found_or_no_diff"})

    annotated_lines, total_redacted_all, truncated_long_lines = await asyncio.to_thread(
        _annotate_and_redact_unified_diff,
        diff_res.stdout_text,
        old_pem_map=old_pem_map,
        new_pem_map=new_pem_map,
    )
    total_lines = len(annotated_lines)

    # Continuation header when paging mid-file / mid-hunk
    continuation_lines: list[str] = []
    if 0 < offset < total_lines:
        first_rec = annotated_lines[offset]
        if not first_rec.is_file_start and first_rec.file_headers:
            continuation_lines.append("# [CONTINUED]")
            continuation_lines.extend(first_rec.file_headers)
        if not first_rec.is_file_start and not first_rec.is_hunk_start and first_rec.hunk_header:
            continuation_lines.append(first_rec.hunk_header)

    # Reserve exact envelope space so entire JSON payload stays strictly within budget
    envelope_stub: dict[str, Any] = {
        "ok": True,
        "mode": ctx["mode"],
        "disk_aligned": ctx["disk_aligned"],
        "diff": "",
        "total_lines": total_lines,
        "returned_range": {"start_line": offset, "end_line": total_lines, "count": total_lines},
        "has_more": True,
        "next_offset": total_lines,
        "truncated": True,
        "truncated_long_lines": truncated_long_lines,
        "redacted_secrets_count": total_redacted_all,
        "skipped_files": skipped_files,
    }
    if diff_res.truncated_buffer:
        envelope_stub["buffer_truncated"] = True
    if ctx["alignment_warning"]:
        envelope_stub["alignment_warning"] = ctx["alignment_warning"]
    envelope_overhead = len(json.dumps(envelope_stub, ensure_ascii=False)) + 16
    diff_char_budget = max(0, budget - envelope_overhead)

    # Trim continuation headers if they alone exceed tight budget
    kept_continuation: list[str] = []
    used_chars = 0
    for c_ln in continuation_lines:
        c_add = (len(json.dumps(c_ln, ensure_ascii=False)) - 2) + (2 if kept_continuation else 0)
        if used_chars + c_add <= max(0, diff_char_budget - 40):
            kept_continuation.append(c_ln)
            used_chars += c_add
        else:
            break
    if kept_continuation:
        used_chars += 2  # separator \n between continuation and first raw line

    selected_raw_lines: list[str] = []
    if offset < total_lines:
        end_limit = min(total_lines, offset + max_lines_clamped)
        for idx in range(offset, end_limit):
            line_str = annotated_lines[idx].text
            add_len = (len(json.dumps(line_str, ensure_ascii=False)) - 2) + (2 if selected_raw_lines else 0)
            if used_chars + add_len > diff_char_budget:
                if not selected_raw_lines:
                    # Single line alone exceeds tight budget: trim safely by JSON-escaped length so total payload <= budget
                    avail = max(0, diff_char_budget - used_chars)
                    suffix = "... [TRUNCATED]"
                    if avail > len(suffix) + 4:
                        lo, hi = 0, len(line_str)
                        while lo < hi:
                            mid = (lo + hi + 1) // 2
                            cand = line_str[:mid] + suffix
                            if len(json.dumps(cand, ensure_ascii=False)) - 2 <= avail:
                                lo = mid
                            else:
                                hi = mid - 1
                        selected_raw_lines.append(line_str[:lo] + suffix)
                    elif avail > 0:
                        selected_raw_lines.append(line_str[:avail])
                    else:
                        selected_raw_lines.append("")
                break
            selected_raw_lines.append(line_str)
            used_chars += add_len

    returned_count = len(selected_raw_lines)
    end_offset = offset + returned_count
    has_more = end_offset < total_lines
    next_offset: int | None = end_offset if has_more else None

    out_parts: list[str] = []
    if kept_continuation and selected_raw_lines:
        out_parts.extend(kept_continuation)
    out_parts.extend(selected_raw_lines)
    diff_output = "\n".join(out_parts)

    # Accurate redaction count matching returned content when paginated/trimmed
    returned_redactions = (
        total_redacted_all
        if (offset == 0 and not has_more and returned_count == total_lines)
        else count_redacted_placeholders("\n".join(selected_raw_lines))
    )

    resp = {
        "ok": True,
        "mode": ctx["mode"],
        "disk_aligned": ctx["disk_aligned"],
        "diff": diff_output,
        "total_lines": total_lines,
        "returned_range": {
            "start_line": offset,
            "end_line": end_offset,
            "count": returned_count,
        },
        "has_more": has_more,
        "next_offset": next_offset,
        "truncated": has_more or diff_res.truncated_buffer,
        "truncated_long_lines": truncated_long_lines,
        "redacted_secrets_count": returned_redactions,
        "skipped_files": skipped_files,
    }
    if diff_res.truncated_buffer:
        resp["buffer_truncated"] = True
    if ctx["alignment_warning"]:
        resp["alignment_warning"] = ctx["alignment_warning"]
    return resp
