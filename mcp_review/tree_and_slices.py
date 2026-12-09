"""BFS repository tree traversal and batch local file slice reader."""

from __future__ import annotations

import asyncio
import json
import os
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .git_ops import get_workspace_meta
from .security import (
    FileReadError,
    PathValidationError,
    RepoIgnoreMatcher,
    clamp_max_answer_chars,
    count_redacted_placeholders,
    is_sensitive_file,
    is_symlink_or_junction,
    iter_safe_sorted_entries,
    read_text_file_safe,
    redact_selected_lines,
    truncate_long_line,
    validate_path,
)

DEFAULT_SLICE_LINES = 300
HARD_MAX_SLICE_LINES = 500
HARD_MAX_TREE_DEPTH = 10
HARD_MAX_TREE_ENTRIES = 1000


@dataclass
class _TreeNode:
    name: str
    rel_posix: str
    is_dir: bool
    size_bytes: int = 0
    children: list[_TreeNode] = field(default_factory=list)
    omitted_children: int = 0
    depth_limited: bool = False


def _bfs_scan_tree_sync(
    repo_real: str,
    start_real: str,
    start_rel_posix: str,
    *,
    max_depth: int,
    max_entries: int,
) -> dict[str, Any]:
    """Strict breadth-first (BFS) directory scan with forward pruning and per-directory truncation counts."""
    matcher = RepoIgnoreMatcher(repo_real)
    root_label = start_rel_posix if start_rel_posix else "."
    root_node = _TreeNode(name=root_label, rel_posix=start_rel_posix, is_dir=True)

    # Queue holds (node, fs_dir_path, depth)
    queue: deque[tuple[_TreeNode, str, int]] = deque([(root_node, start_real, 0)])
    visited_real_dirs: set[str] = {os.path.normcase(start_real)}
    entries_collected = 0
    truncated = False
    truncated_dirs: dict[str, int] = {}

    while queue:
        cur_node, cur_fs, depth = queue.popleft()
        raw_entries = iter_safe_sorted_entries(cur_fs)

        # Filter entries BEFORE adding to queue / descending (forward pruning)
        visible_entries: list[tuple[str, str, bool, str, int]] = []
        for entry in raw_entries:
            rel_posix = entry.name if not cur_node.rel_posix else f"{cur_node.rel_posix}/{entry.name}"
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                continue

            # Reject symlinks AND Windows NTFS junctions escaping sandbox, creating loops,
            # or pointing to ignored/sensitive internal paths (e.g. .git, node_modules, .env)
            target_rel_for_ignore = rel_posix
            if is_symlink_or_junction(entry):
                try:
                    vp = validate_path(repo_real, rel_posix, allow_missing=False, allow_dir=True)
                    is_dir = vp.is_dir
                    is_file = vp.is_file
                    resolved_fs = vp.real_path
                    target_rel_for_ignore = vp.rel_posix
                except PathValidationError:
                    continue
                if is_dir and os.path.normcase(resolved_fs) in visited_real_dirs:
                    continue
            else:
                resolved_fs = entry.path

            if is_dir:
                if matcher.should_prune_dir(rel_posix) or (
                    target_rel_for_ignore != rel_posix and matcher.should_prune_dir(target_rel_for_ignore)
                ):
                    continue
                visited_real_dirs.add(os.path.normcase(resolved_fs))
                visible_entries.append((entry.name, rel_posix, True, resolved_fs, 0))
            elif is_file:
                ignored, _ = matcher.should_ignore_file(rel_posix, include_gitignore=True)
                if ignored:
                    continue
                if target_rel_for_ignore != rel_posix:
                    t_ignored, _ = matcher.should_ignore_file(target_rel_for_ignore, include_gitignore=True)
                    if t_ignored:
                        continue
                try:
                    size_b = entry.stat(follow_symlinks=True).st_size
                except OSError:
                    size_b = 0
                visible_entries.append((entry.name, rel_posix, False, resolved_fs, size_b))

        if depth >= max_depth:
            if visible_entries:
                cur_node.depth_limited = True
                cur_node.omitted_children = len(visible_entries)
                truncated = True
                truncated_dirs[cur_node.rel_posix or "."] = len(visible_entries)
            continue

        for idx, (name, rel_posix, is_dir, resolved_fs, size_b) in enumerate(visible_entries):
            if entries_collected >= max_entries:
                remaining = len(visible_entries) - idx
                cur_node.omitted_children += remaining
                truncated = True
                truncated_dirs[cur_node.rel_posix or "."] = cur_node.omitted_children
                break

            child = _TreeNode(name=name, rel_posix=rel_posix, is_dir=is_dir, size_bytes=size_b)
            cur_node.children.append(child)
            entries_collected += 1
            if is_dir:
                queue.append((child, resolved_fs, depth + 1))

    # Render collected BFS tree deterministically as compact indented text
    lines: list[str] = [f"{root_node.name}/"]

    def _render(node: _TreeNode, indent_level: int) -> None:
        prefix = "  " * indent_level
        # Deterministic sort: directories first, then files (alphabetical within each)
        sorted_children = sorted(node.children, key=lambda c: (not c.is_dir, c.name.lower(), c.name))
        for child in sorted_children:
            if child.is_dir:
                suffix = ""
                if child.depth_limited and child.omitted_children > 0:
                    suffix = f" [depth limit: +{child.omitted_children} entries]"
                elif child.omitted_children > 0:
                    suffix = f" [truncated: +{child.omitted_children} entries]"
                lines.append(f"{prefix}{child.name}/{suffix}")
                _render(child, indent_level + 1)
            else:
                size_kb = round(child.size_bytes / 1024.0, 1)
                lines.append(f"{prefix}{child.name} ({size_kb} KB)")
        if indent_level == 1 and node.omitted_children > 0:
            lines.append(f"{prefix}... (+{node.omitted_children} more entries omitted)")

    _render(root_node, 1)

    return {
        "tree_lines": lines,
        "entries_shown": entries_collected,
        "truncated": truncated,
        "truncated_dirs": truncated_dirs,
    }


async def get_repo_tree_service(
    repo_real: str,
    *,
    path: str = "",
    max_depth: int = 3,
    max_entries: int = 200,
    max_answer_chars: int = 20000,
) -> dict[str, Any]:
    """Return BFS directory tree with workspace_meta, file sizes (KB), and truncation counts."""
    try:
        vp = await asyncio.to_thread(
            validate_path, repo_real, path, allow_missing=False, allow_dir=True, allow_root=True
        )
    except PathValidationError as exc:
        return {"ok": False, "error_code": exc.code, "error": exc.message}

    if not vp.is_dir:
        return {"ok": False, "error_code": "not_a_directory", "error": f"Path is not a directory: {vp.rel_posix}"}

    depth_clamped = max(1, min(int(max_depth), HARD_MAX_TREE_DEPTH))
    entries_clamped = max(1, min(int(max_entries), HARD_MAX_TREE_ENTRIES))
    budget = clamp_max_answer_chars(max_answer_chars)

    workspace_meta, scan = await asyncio.gather(
        get_workspace_meta(repo_real),
        asyncio.to_thread(
            _bfs_scan_tree_sync,
            repo_real,
            vp.real_path,
            vp.rel_posix,
            max_depth=depth_clamped,
            max_entries=entries_clamped,
        ),
    )

    tree_lines: list[str] = scan["tree_lines"]
    truncated = bool(scan["truncated"])

    raw_trunc_dirs: dict[str, int] = scan["truncated_dirs"]
    kept_trunc_dirs: dict[str, int] = {}
    trunc_dirs_omitted = 0

    resp: dict[str, Any] = {
        "ok": True,
        "workspace_meta": workspace_meta,
        "base_path": vp.rel_posix or ".",
        "max_depth": depth_clamped,
        "max_entries": entries_clamped,
        "entries_shown": scan["entries_shown"],
        "truncated": truncated,
        "truncated_dirs": kept_trunc_dirs,
        "tree": "",
    }
    base_overhead = len(json.dumps(resp, ensure_ascii=False)) + 40
    # Cap truncated_dirs to at most 20% of remaining budget so tree output always has room & stays <= budget
    remaining_for_payload = max(0, budget - base_overhead)
    td_budget = remaining_for_payload // 5
    td_used = 2
    for k, v in sorted(raw_trunc_dirs.items()):
        pair_cost = len(json.dumps({k: v}, ensure_ascii=False))
        if td_used + pair_cost <= td_budget:
            kept_trunc_dirs[k] = v
            td_used += pair_cost
        else:
            trunc_dirs_omitted += 1
    if trunc_dirs_omitted > 0:
        resp["truncated_dirs_omitted_count"] = trunc_dirs_omitted
        resp["truncated"] = True

    overhead = len(json.dumps(resp, ensure_ascii=False)) + 8
    tree_budget = max(0, budget - overhead)

    kept_lines: list[str] = []
    used = 0
    trunc_notice_reserve = 44
    for idx, ln in enumerate(tree_lines):
        esc_add = (len(json.dumps(ln, ensure_ascii=False)) - 2) + (2 if kept_lines else 0)
        is_last = idx == len(tree_lines) - 1
        limit_here = tree_budget if is_last else max(0, tree_budget - trunc_notice_reserve)
        if used + esc_add > limit_here:
            omitted_lines = len(tree_lines) - idx
            notice = f"... [truncated: +{omitted_lines} lines]"
            notice_add = (len(json.dumps(notice, ensure_ascii=False)) - 2) + (2 if kept_lines else 0)
            if used + notice_add <= tree_budget:
                kept_lines.append(notice)
            resp["truncated"] = True
            break
        kept_lines.append(ln)
        used += esc_add

    resp["tree"] = "\n".join(kept_lines)
    return resp


def _read_single_slice_sync(
    repo_real: str,
    spec: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
    raw_path = spec.get("path", "")
    try:
        vp = validate_path(repo_real, raw_path, allow_missing=False, allow_dir=False)
    except PathValidationError as exc:
        return None, {"path": str(raw_path), "reason": exc.code, "detail": exc.message}

    if is_sensitive_file(vp.rel_posix):
        return None, {"path": vp.rel_posix, "reason": "blocked_sensitive_file"}

    try:
        content = read_text_file_safe(vp)
    except FileReadError as exc:
        return None, {"path": vp.rel_posix, "reason": exc.code, "detail": exc.message}

    total_lines = content.total_lines
    raw_start = spec.get("start_line")
    raw_end = spec.get("end_line")

    start_line = 1 if (raw_start is None or int(raw_start) < 1) else int(raw_start)
    if raw_end is None or int(raw_end) <= 0:
        req_end = start_line + DEFAULT_SLICE_LINES - 1
    else:
        req_end = int(raw_end)
        if req_end < start_line:
            req_end = start_line

    # Hard cap 500 lines per slice
    capped_by_hard_limit = False
    if req_end - start_line + 1 > HARD_MAX_SLICE_LINES:
        req_end = start_line + HARD_MAX_SLICE_LINES - 1
        capped_by_hard_limit = True

    if total_lines == 0 or start_line > total_lines:
        return {
            "path": vp.rel_posix,
            "total_lines": total_lines,
            "start_line": start_line,
            "end_line": min(req_end, total_lines),
            "truncated": False,
            "truncated_long_lines": 0,
            "redacted_secrets_count": 0,
            "content": "",
        }, None

    actual_end = min(req_end, total_lines)
    slice_raw_lines = content.lines[start_line - 1 : actual_end]

    # PEM-aware redaction against full file text (blocks mid-PEM slice leaks)
    raw_items: list[tuple[int, str, object]] = [
        (start_line + offset_idx, raw_ln, None)
        for offset_idx, raw_ln in enumerate(slice_raw_lines)
    ]
    redacted_items, redacted_count = redact_selected_lines(content.text, raw_items)

    formatted_lines: list[str] = []
    truncated_long_lines = 0
    width = max(3, len(str(actual_end)))
    for ln_no, red_ln, _ in redacted_items:
        display_ln, was_long = truncate_long_line(red_ln)
        if was_long:
            truncated_long_lines += 1
        formatted_lines.append(f"{ln_no:>{width}} | {display_ln}")

    redacted_text = "\n".join(formatted_lines)

    truncated = (actual_end < total_lines) or capped_by_hard_limit
    return {
        "path": vp.rel_posix,
        "total_lines": total_lines,
        "start_line": start_line,
        "end_line": actual_end,
        "truncated": truncated,
        "truncated_long_lines": truncated_long_lines,
        "redacted_secrets_count": redacted_count,
        "content": redacted_text,
    }, None


async def read_file_slices_service(
    repo_real: str,
    *,
    slices: list[dict[str, Any]],
    max_answer_chars: int = 20000,
) -> dict[str, Any]:
    """Batch read 1-5 local file slices with 1-based line numbers, secret redaction, and item-boundary budget."""
    if not isinstance(slices, list) or len(slices) == 0:
        return {"ok": False, "error_code": "invalid_arguments", "error": "slices must be a non-empty list of 1-5 items."}
    if len(slices) > 5:
        return {"ok": False, "error_code": "invalid_arguments", "error": "slices accepts at most 5 items per call."}

    budget = clamp_max_answer_chars(max_answer_chars)

    results_raw = await asyncio.gather(
        *[asyncio.to_thread(_read_single_slice_sync, repo_real, dict(item)) for item in slices]
    )

    items_out: list[dict[str, Any]] = []
    skipped_files: list[dict[str, str]] = []
    omitted_items: list[dict[str, Any]] = []
    redacted_total = 0

    candidates: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for req_spec, (ok_item, skip_item) in zip(slices, results_raw):
        if skip_item is not None:
            skipped_files.append(skip_item)
        elif ok_item is not None:
            candidates.append((dict(req_spec), ok_item))

    resp: dict[str, Any] = {
        "ok": True,
        "slices": items_out,
        "skipped_files": skipped_files,
        "omitted_items": omitted_items,
        "truncated": False,
        "redacted_secrets_count": 0,
    }
    used = len(json.dumps(resp, ensure_ascii=False)) + 48
    omitted_overflow = 0

    for idx, (req_spec, item) in enumerate(candidates):
        cost = len(json.dumps(item, ensure_ascii=False)) + 2
        if used + cost <= budget - 32:
            items_out.append(item)
            redacted_total += int(item.get("redacted_secrets_count", 0))
            used += cost
        elif not items_out:
            # First item alone exceeds tight budget: trim cleanly by full line boundary within exact JSON budget
            item_copy = dict(item, content="", truncated=True)
            item_overhead = len(json.dumps(item_copy, ensure_ascii=False)) + 2
            remaining_after_stub = max(0, budget - used - item_overhead)
            # Reserve space for at least 1 omitted_items record when additional slices remain
            reserve = min(130, remaining_after_stub // 2) if idx + 1 < len(candidates) else 16
            allowed_content = max(0, remaining_after_stub - reserve)
            lines = item["content"].split("\n")
            kept: list[str] = []
            c_used = 0
            for ln in lines:
                esc_add = (len(json.dumps(ln, ensure_ascii=False)) - 2) + (2 if kept else 0)
                if c_used + esc_add > allowed_content:
                    if not kept and allowed_content > 8:
                        suffix = "..."
                        lo, hi = 0, len(ln)
                        while lo < hi:
                            mid = (lo + hi + 1) // 2
                            if len(json.dumps(ln[:mid] + suffix, ensure_ascii=False)) - 2 <= allowed_content:
                                lo = mid
                            else:
                                hi = mid - 1
                        if lo > 0:
                            kept.append(ln[:lo] + suffix)
                    break
                kept.append(ln)
                c_used += esc_add
            item_copy["content"] = "\n".join(kept)
            item_copy["redacted_secrets_count"] = count_redacted_placeholders(item_copy["content"])
            # Extract real line number from last kept formatted line ("  42 | ...")
            last_ln_num = item_copy["start_line"] + len(kept) - 1 if kept else item_copy["start_line"]
            if kept and "|" in kept[-1]:
                head_num = kept[-1].split("|", 1)[0].strip()
                if head_num.isdigit():
                    last_ln_num = int(head_num)
            item_copy["end_line"] = last_ln_num
            items_out.append(item_copy)
            redacted_total += item_copy["redacted_secrets_count"]
            used += len(json.dumps(item_copy, ensure_ascii=False)) + 2
            resp["truncated"] = True
        else:
            # Strict item-boundary budgeting: emit unincluded slice spec intact into omitted_items
            req_start = req_spec.get("start_line")
            req_end = req_spec.get("end_line")
            omit_rec = {
                "path": item["path"],
                "start_line": req_start if req_start is not None else item["start_line"],
                "end_line": req_end if req_end is not None else item["end_line"],
                "reason": "budget_exceeded",
            }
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
