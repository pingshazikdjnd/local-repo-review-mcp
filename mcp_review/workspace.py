"""Workspace registry (projects.json) and repository path resolution."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Callable

from .security import (
    FORCED_IGNORE_DIRS,
    _is_within_root,
    has_control_chars,
    normalize_windows_real_path,
)

# Keep projects.json in the exact same directory as local_repo_mcp.py (D:\mcp\projects.json)
REGISTRY_FILE = Path(__file__).resolve().parent.parent / "projects.json"
_REGISTRY_LOCK = threading.Lock()


def _read_registry_unlocked() -> tuple[dict, str]:
    default_data = {"projects": {}, "roots": []}
    if not REGISTRY_FILE.exists():
        REGISTRY_FILE.write_text(json.dumps(default_data, ensure_ascii=False, indent=2), encoding="utf-8")
        return default_data, ""
    try:
        data = json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))
    except Exception as exc:
        return default_data, f"projects.json 格式有误，请检查 JSON 语法: {exc}"

    if not isinstance(data, dict):
        return default_data, "projects.json 格式有误，根节点必须为对象。"

    projects = data["projects"] if "projects" in data else {}
    roots = data["roots"] if "roots" in data else []
    if not isinstance(projects, dict):
        return default_data, "projects.json 格式有误，projects 字段必须为对象。"
    if not isinstance(roots, list):
        return default_data, "projects.json 格式有误，roots 字段必须为数组。"

    clean_projects = {
        str(k): str(v)
        for k, v in projects.items()
        if isinstance(k, str) and isinstance(v, str)
    }
    clean_roots = [str(r) for r in roots if isinstance(r, str)]
    return {"projects": clean_projects, "roots": clean_roots}, ""


def _write_registry_unlocked(data: dict) -> None:
    payload = json.dumps(data, ensure_ascii=False, indent=2)
    parent = REGISTRY_FILE.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".projects_", suffix=".tmp", dir=str(parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(tmp_path, REGISTRY_FILE)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def load_registry() -> tuple[dict, str]:
    """Read projects.json live on every call; auto-initialize if missing; validate schema types."""
    with _REGISTRY_LOCK:
        return _read_registry_unlocked()


def save_registry(data: dict) -> None:
    """Atomically write projects.json under lock to prevent corruption under concurrent calls."""
    with _REGISTRY_LOCK:
        _write_registry_unlocked(data)


def mutate_registry(mutator: Callable[[dict], tuple[bool, str]]) -> str:
    """
    Execute an atomic read-modify-write transaction on projects.json under _REGISTRY_LOCK.
    `mutator(data)` returns `(should_save, message)`.
    """
    with _REGISTRY_LOCK:
        data, err = _read_registry_unlocked()
        if err:
            return err
        should_save, message = mutator(data)
        if should_save:
            _write_registry_unlocked(data)
        return message


def resolve_repo(repo_path: str) -> tuple[Path | None, str]:
    """
    Resolve repository root by existing priority:
    1. Registered alias in projects.json (case-insensitive)
    2. Direct absolute path
    3. Scan 1-2 levels under registered roots (sandboxed inside each root)
    Returns normalized realpath Path on success.
    """
    if not isinstance(repo_path, str):
        return None, "请提供项目名称或完整本地路径。"
    if has_control_chars(repo_path):
        return None, "项目路径包含非法控制字符。"

    raw = repo_path.strip()
    if not raw:
        return None, "请提供项目名称或完整本地路径。"
    # Reject leading/trailing quotes rather than silently stripping dangerous input
    if raw[0] in ('"', "'") or raw[-1] in ('"', "'"):
        return None, "项目路径不能包含首尾引号。"

    data, err = load_registry()
    if err:
        return None, err

    # 1. Registered alias (case-insensitive)
    for alias, saved_path in data.get("projects", {}).items():
        if alias and alias.lower() == raw.lower():
            if not saved_path or not saved_path.strip():
                return None, f"已登记路径为空: {alias}"
            real_str = normalize_windows_real_path(Path(saved_path.strip()).expanduser())
            p = Path(real_str)
            return (p, "") if p.is_dir() else (None, f"已登记路径不存在: {saved_path}")

    # 2. Direct absolute path
    direct = Path(raw).expanduser()
    if direct.is_absolute():
        real_str = normalize_windows_real_path(direct)
        resolved = Path(real_str)
        return (resolved, "") if resolved.is_dir() else (None, f"找不到目录: {resolved}")

    # 3. Search 1-2 levels inside configured roots (preventing '.' or '..' exposure/traversal)
    raw_parts = Path(raw).parts
    if not raw_parts or raw in (".", "..") or any(part in (".", "..") for part in raw_parts) or raw_parts[0].startswith("."):
        return None, f"非法项目名称: {raw}"

    for root_str in data.get("roots", []):
        if not root_str or not root_str.strip():
            continue
        root_real = normalize_windows_real_path(Path(root_str.strip()).expanduser())
        if not os.path.isdir(root_real):
            continue
        norm_root = os.path.normcase(root_real)
        candidate_real = normalize_windows_real_path(os.path.join(root_real, raw))
        if (
            os.path.normcase(candidate_real) != norm_root
            and _is_within_root(root_real, candidate_real)
            and os.path.isdir(candidate_real)
        ):
            return Path(candidate_real), ""
        try:
            with os.scandir(root_real) as it:
                entries = sorted(it, key=lambda e: (e.name.lower(), e.name))
        except OSError:
            continue
        for entry in entries:
            if not entry.is_dir() or entry.name.lower() in FORCED_IGNORE_DIRS or entry.name.startswith("."):
                continue
            nested_real = normalize_windows_real_path(os.path.join(entry.path, raw))
            if (
                os.path.normcase(nested_real) != norm_root
                and _is_within_root(root_real, nested_real)
                and os.path.isdir(nested_real)
            ):
                return Path(nested_real), ""

    return None, f"未找到项目 '{raw}'。请先调 list_projects 查看，或把完整路径发给 add_project 登记。"
