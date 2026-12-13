"""Local Read-Only Code Review MCP Server (FastMCP / stdio transport)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from fastmcp import FastMCP
from typing_extensions import NotRequired, TypedDict

from mcp_review.banner import print_startup_banner
from mcp_review.git_ops import get_git_changes_service, get_git_diff_service
from mcp_review.outline import get_file_outline_service
from mcp_review.search import search_code_service
from mcp_review.security import (
    DEFAULT_MAX_ANSWER_CHARS,
    FORCED_IGNORE_DIRS,
    has_control_chars,
    normalize_windows_real_path,
)
from mcp_review.tree_and_slices import get_repo_tree_service, read_file_slices_service
from mcp_review.workspace import REGISTRY_FILE, load_registry, mutate_registry, resolve_repo

mcp = FastMCP("local-repo-review")


class SliceSpec(TypedDict):
    path: str
    start_line: NotRequired[int]
    end_line: NotRequired[int]


async def _resolve_repo_or_error(repo_path: str) -> tuple[str | None, dict[str, Any] | None]:
    repo, err = await asyncio.to_thread(resolve_repo, repo_path)
    if err or repo is None:
        return None, {
            "ok": False,
            "error_code": "workspace_not_found",
            "error": err or f"Unable to resolve repository: {repo_path}",
        }
    return str(repo), None


# ---------------------------------------------------------------------------
# Workspace Registry Management Tools (preserved existing mechanism)
# ---------------------------------------------------------------------------

@mcp.tool
async def add_project(path: str, alias: str = "", as_root: bool = False) -> str:
    """
    将本地项目路径（或父目录）永久登记到 projects.json，无需重启服务。
    - path: 本地文件夹的完整路径（如 'D:/work/my-app'）。
    - alias: 可选简称，留空则默认使用文件夹名。
    - as_root: 设为 True 时将该路径作为父目录加入 roots，自动扫描其下所有子项目。
    """
    try:
        if has_control_chars(path) or has_control_chars(alias):
            return "添加失败：路径或别名包含非法控制字符。"

        cleaned_path = path.strip()
        if not cleaned_path or cleaned_path[0] in ('"', "'") or cleaned_path[-1] in ('"', "'"):
            return "添加失败：路径为空或包含首尾引号。"

        def _apply() -> str:
            target = Path(normalize_windows_real_path(Path(cleaned_path).expanduser()))
            if not target.is_dir():
                return f"添加失败，目录不存在: {target}"

            posix_path = target.as_posix()

            if as_root:
                norm_new = posix_path.lower()

                def _mut_root(data: dict) -> tuple[bool, str]:
                    existing_norms = {
                        Path(normalize_windows_real_path(Path(r.strip()).expanduser())).as_posix().lower()
                        for r in data["roots"]
                        if isinstance(r, str) and r.strip()
                    }
                    if norm_new in existing_norms:
                        return False, f"该父目录已存在: {posix_path}"
                    data["roots"].append(posix_path)
                    return True, f"已添加父目录: {posix_path}（写入 {REGISTRY_FILE.name}）"

                return mutate_registry(_mut_root)

            key = alias.strip() or target.name
            if not key:
                return f"添加失败：无法从根路径 '{posix_path}' 推导项目名，请显式传入非空 alias。"

            def _mut_proj(data: dict) -> tuple[bool, str]:
                # Case-insensitive override so updating 'MyApp' with 'myapp' never leaves a shadowed duplicate
                stale_keys = [k for k in data["projects"] if k.lower() == key.lower() and k != key]
                for sk in stale_keys:
                    data["projects"].pop(sk, None)
                data["projects"][key] = posix_path
                return True, f"已登记项目 [{key}] -> {posix_path}（写入 {REGISTRY_FILE.name}）"

            return mutate_registry(_mut_proj)

        return await asyncio.to_thread(_apply)
    except Exception as exc:
        return f"添加项目失败: {exc}"


@mcp.tool
async def list_projects(keyword: str = "") -> str:
    """列出 projects.json 中登记的项目，以及 roots 父目录下扫描到的项目。"""
    def _scan() -> str:
        data, err = load_registry()
        if err:
            return err

        kw = keyword.strip().lower()
        found: list[str] = []
        seen: set[str] = set()

        for alias, p_str in data["projects"].items():
            if not alias or not p_str or not p_str.strip():
                continue
            p = Path(normalize_windows_real_path(Path(p_str.strip()).expanduser()))
            if not kw or kw in alias.lower() or kw in p.name.lower():
                status = "[Git]" if (p / ".git").exists() else ("[Dir]" if p.is_dir() else "[路径失效]")
                found.append(f"[已登记]{status} {alias} -> {p.as_posix()}")
                seen.add(p.as_posix().lower())

        for root_str in data["roots"]:
            if not root_str or not root_str.strip():
                continue
            root = Path(normalize_windows_real_path(Path(root_str.strip()).expanduser()))
            if not root.is_dir():
                continue
            try:
                entries = sorted(root.iterdir(), key=lambda e: e.name.lower())
            except OSError:
                continue
            for entry in entries:
                if not entry.is_dir() or entry.name.lower() in FORCED_IGNORE_DIRS or entry.name.startswith("."):
                    continue
                is_git = (entry / ".git").exists()
                ep = Path(normalize_windows_real_path(entry)).as_posix()
                if ep.lower() not in seen and (not kw or kw in entry.name.lower()):
                    found.append(f"[扫描]{'[Git]' if is_git else '[Dir]'} {entry.name} -> {ep}")
                    seen.add(ep.lower())
                if not is_git:
                    try:
                        subs = sorted(entry.iterdir(), key=lambda e: e.name.lower())
                    except OSError:
                        continue
                    for sub in subs:
                        if sub.is_dir() and (sub / ".git").exists():
                            sp = Path(normalize_windows_real_path(sub)).as_posix()
                            if sp.lower() not in seen and (not kw or kw in sub.name.lower()):
                                found.append(f"[扫描][Git] {entry.name}/{sub.name} -> {sp}")
                                seen.add(sp.lower())

        if not found:
            return f"清单为空或无匹配项。请手动编辑 {REGISTRY_FILE.as_posix()}，或调用 add_project 添加路径。"
        return "\n".join(found)

    try:
        return await asyncio.to_thread(_scan)
    except Exception as exc:
        return f"读取项目列表失败: {exc}"


# ---------------------------------------------------------------------------
# 6 High-Cohesion Read-Only Progressive Code Review Tools
# ---------------------------------------------------------------------------

@mcp.tool
async def get_repo_tree(
    repo_path: str,
    path: str = "",
    max_depth: int = 3,
    max_entries: int = 200,
    max_answer_chars: int = DEFAULT_MAX_ANSWER_CHARS,
) -> dict[str, Any]:
    """
    广度优先（BFS）获取仓库目录树、文件大小（KB）、截断计数与 workspace_meta。
    - repo_path: 已登记项目简称或完整本地路径。
    - path: 可选子目录相对路径，留空表示仓库根目录。
    - max_depth: 最大遍历深度（默认 3，上限 10）。
    - max_entries: 最大展示条目数（默认 200，上限 1000）。
    - max_answer_chars: 响应字符预算（默认 20000，硬上限 40000）。
    """
    try:
        repo_real, err = await _resolve_repo_or_error(repo_path)
        if err or repo_real is None:
            return err  # type: ignore[return-value]
        return await get_repo_tree_service(
            repo_real,
            path=path,
            max_depth=max_depth,
            max_entries=max_entries,
            max_answer_chars=max_answer_chars,
        )
    except Exception as exc:
        return {"ok": False, "error_code": "internal_error", "error": f"get_repo_tree failed: {exc}"}


@mcp.tool
async def get_git_changes(
    repo_path: str,
    base_ref: str = "",
    head_ref: str = "",
    max_untracked: int = 100,
    max_answer_chars: int = DEFAULT_MAX_ANSWER_CHARS,
) -> dict[str, Any]:
    """
    获取 Git 变更索引、增删体量、提交摘要、未追踪文件与 workspace_meta。
    - 均不传 base_ref/head_ref：HEAD 对比当前工作区 + 未追踪新文件；
    - 仅传 base_ref：merge-base(base_ref, HEAD) 对比当前工作区 + 未追踪新文件 + 最多 20 条 commits；
    - 两者均传：base_ref...head_ref 三点历史比对（不含未追踪）+ commits + disk_aligned 对齐校验。
    """
    try:
        repo_real, err = await _resolve_repo_or_error(repo_path)
        if err or repo_real is None:
            return err  # type: ignore[return-value]
        return await get_git_changes_service(
            repo_real,
            base_ref=base_ref,
            head_ref=head_ref,
            max_untracked=max_untracked,
            max_answer_chars=max_answer_chars,
        )
    except Exception as exc:
        return {"ok": False, "error_code": "internal_error", "error": f"get_git_changes failed: {exc}"}


@mcp.tool
async def get_git_diff(
    repo_path: str,
    file_paths: list[str],
    base_ref: str = "",
    head_ref: str = "",
    context_lines: int = 2,
    ignore_whitespace: bool = False,
    offset_lines: int = 0,
    max_lines: int = 400,
    max_answer_chars: int = DEFAULT_MAX_ANSWER_CHARS,
) -> dict[str, Any]:
    """
    按文件路径列表（1-10 个）获取预标行号、密钥脱敏、可精确翻页的 Git Diff（保真重命名与已删除文件）。
    - file_paths: 必填，1-10 个相对仓库路径。
    - context_lines: 上下文行数（默认 2）。
    - ignore_whitespace: 默认 false，严防吞掉 Python 缩进；仅 true 时加 -w。
    - offset_lines / max_lines: 精确行分页（默认 400，硬上限 600）；翻页时自动补全文件与 hunk 续接头。
    """
    try:
        repo_real, err = await _resolve_repo_or_error(repo_path)
        if err or repo_real is None:
            return err  # type: ignore[return-value]
        return await get_git_diff_service(
            repo_real,
            file_paths=file_paths,
            base_ref=base_ref,
            head_ref=head_ref,
            context_lines=context_lines,
            ignore_whitespace=ignore_whitespace,
            offset_lines=offset_lines,
            max_lines=max_lines,
            max_answer_chars=max_answer_chars,
        )
    except Exception as exc:
        return {"ok": False, "error_code": "internal_error", "error": f"get_git_diff failed: {exc}"}


@mcp.tool
async def search_code(
    repo_path: str,
    query: str,
    is_regex: bool = False,
    path: str = "",
    file_glob: str = "",
    case_sensitive: bool = True,
    context_lines: int = 1,
    max_matches: int = 30,
    max_matches_per_file: int = 5,
    max_answer_chars: int = DEFAULT_MAX_ANSWER_CHARS,
) -> dict[str, Any]:
    """
    基于 ripgrep 的高性能零 ReDoS 代码搜索（内置 5s 超时、单文件防刷屏、密钥脱敏与超长行跳过）。
    - query: 搜索关键字或正则表达式（安全支持 '-' 开头关键字）。
    - path: 可选子目录或单文件相对路径。
    - file_glob: 可选正向通配过滤（如 '*.ts'、'*.{ts,tsx}'、'src/**/*.py'）。
    - max_matches_per_file: 单文件最多命中条数（默认 5，硬上限 20）。
    """
    try:
        repo_real, err = await _resolve_repo_or_error(repo_path)
        if err or repo_real is None:
            return err  # type: ignore[return-value]
        return await search_code_service(
            repo_real,
            query=query,
            is_regex=is_regex,
            path=path,
            file_glob=file_glob,
            case_sensitive=case_sensitive,
            context_lines=context_lines,
            max_matches=max_matches,
            max_matches_per_file=max_matches_per_file,
            max_answer_chars=max_answer_chars,
        )
    except Exception as exc:
        return {"ok": False, "error_code": "internal_error", "error": f"search_code failed: {exc}"}


@mcp.tool
async def get_file_outline(
    repo_path: str,
    paths: list[str],
    include_imports: bool = True,
    max_answer_chars: int = DEFAULT_MAX_ANSWER_CHARS,
) -> dict[str, Any]:
    """
    批量提取 1-5 个文件的 Tree-sitter 契约骨架（保留接口/类型/字段/装饰器/属性，仅折叠函数执行体，带 1-based 行区间）。
    - paths: 1-5 个相对仓库路径。
    - include_imports: 是否保留 import/use 语句（默认 true）。
    - max_answer_chars: 超限时按文件边界截断并将剩余文件写入 omitted_items。
    """
    try:
        repo_real, err = await _resolve_repo_or_error(repo_path)
        if err or repo_real is None:
            return err  # type: ignore[return-value]
        return await get_file_outline_service(
            repo_real,
            paths=paths,
            include_imports=include_imports,
            max_answer_chars=max_answer_chars,
        )
    except Exception as exc:
        return {"ok": False, "error_code": "internal_error", "error": f"get_file_outline failed: {exc}"}


@mcp.tool
async def read_file_slices(
    repo_path: str,
    slices: list[SliceSpec],
    max_answer_chars: int = DEFAULT_MAX_ANSWER_CHARS,
) -> dict[str, Any]:
    """
    批量读取 1-5 个本地文件切片（1-based 闭区间行号、单切片默认 300 行/硬上限 500 行、密钥脱敏、超长单行截断）。
    - slices: [{ path, start_line?, end_line? }, ...]（1-5 项）。
    - max_answer_chars: 超限时按条目边界截断并将剩余切片写入 omitted_items。
    """
    try:
        repo_real, err = await _resolve_repo_or_error(repo_path)
        if err or repo_real is None:
            return err  # type: ignore[return-value]
        return await read_file_slices_service(
            repo_real,
            slices=slices,  # type: ignore[arg-type]
            max_answer_chars=max_answer_chars,
        )
    except Exception as exc:
        return {"ok": False, "error_code": "internal_error", "error": f"read_file_slices failed: {exc}"}


if __name__ == "__main__":
    print_startup_banner(server_name=mcp.name, tool_count=8)
    mcp.run(show_banner=False)
