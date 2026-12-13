"""Windows-safe stderr startup banner for local-repo-review MCP server."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import fastmcp
from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from .git_ops import resolve_git_executable
from .search import resolve_ripgrep_executable
from .workspace import REGISTRY_FILE, load_registry

_LOGO_ASCII = "\n".join(
    [
        r" _     ___   ____    _    _       ____  _____ ____   ___  ",
        r"| |   / _ \ / ___|  / \  | |     |  _ \| ____|  _ \ / _ \ ",
        r"| |  | | | | |     / _ \ | |     | |_) |  _| | |_) | | | |",
        r"| |__| |_| | |___ / ___ \| |___  |  _ <| |___|  __/| |_| |",
        r"|_____\___/ \____/_/   \_\_____| |_| \_\_____|_|    \___/ ",
    ]
)

_MAX_LISTED_ITEMS = 5


def _truncate_text(value: str, max_len: int = 44) -> str:
    """Shorten overly long paths or aliases so the 80-col panel stays single-line."""
    if len(value) <= max_len:
        return value
    if max_len <= 10:
        return value[:max_len]
    keep_head = (max_len - 3) // 2
    keep_tail = max_len - 3 - keep_head
    return f"{value[:keep_head]}...{value[-keep_tail:]}"


def _is_existing_dir(raw_path: str) -> bool:
    cleaned = raw_path.strip()
    if not cleaned:
        return False
    try:
        return os.path.isdir(Path(cleaned).expanduser())
    except OSError:
        return False


def _collect_workspace_summary() -> tuple[dict[str, Any], str]:
    """Read projects.json without creating an empty file on disk as a startup side effect."""
    if not REGISTRY_FILE.exists():
        return {"projects": {}, "roots": []}, ""
    return load_registry()


def build_startup_banner(
    server_name: str = "local-repo-review",
    tool_count: int = 8,
    *,
    registry_data: dict[str, Any] | None = None,
    registry_error: str | None = None,
    rg_exe: str | None = None,
    git_exe: str | None = None,
    rg_checked: bool = False,
    git_checked: bool = False,
) -> Panel:
    """Build a pure-ASCII/box-drawing Rich Panel safe for all Windows consoles."""
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

    logo_text = Text(_LOGO_ASCII, style="bold cyan", no_wrap=True)
    subtitle = Text(
        f"{server_name}  |  FastMCP v{fastmcp.__version__}  |  Python {py_ver}  |  stdio",
        style="bold white",
    )

    # 1. Runtime & security environment self-check
    resolved_rg = rg_exe if rg_checked else resolve_ripgrep_executable()
    resolved_git = git_exe if git_checked else resolve_git_executable()

    env_table = Table.grid(padding=(0, 1))
    env_table.add_column(style="bold cyan", justify="left", no_wrap=True)
    env_table.add_column(justify="left")

    rg_status = (
        Text("[OK] ripgrep 已就绪 (高速检索模式)", style="green")
        if resolved_rg
        else Text("[FALLBACK] 未检测到 rg，已自动切换 Python 检索", style="yellow")
    )
    git_status = (
        Text("[OK] git 已就绪 (只读防注入模式)", style="green")
        if resolved_git
        else Text("[WARN] 未检测到 git，Git 变更/Diff 工具不可用", style="yellow")
    )
    sec_status = Text(
        f"[STRICT] 只读沙箱 + 密钥脱敏 + .gitignore 隔离 ({tool_count} tools)",
        style="bright_blue",
    )

    env_table.add_row("Search   :", rg_status)
    env_table.add_row("Git      :", git_status)
    env_table.add_row("Security :", sec_status)

    # 2. Workspace registry status
    if registry_data is None and registry_error is None:
        data, err = _collect_workspace_summary()
    else:
        data = registry_data or {"projects": {}, "roots": []}
        err = registry_error or ""

    ws_lines: list[Text] = []
    if err:
        ws_lines.append(Text(f"[WARN] projects.json 读取异常: {_truncate_text(err, 56)}", style="yellow"))
    else:
        projects = data.get("projects", {})
        roots = data.get("roots", [])
        proj_items = [(k, v) for k, v in projects.items() if k and isinstance(v, str)]
        root_items = [r for r in roots if isinstance(r, str) and r.strip()]

        summary_line = Text.assemble(
            ("Projects : ", "bold cyan"),
            (f"已登记 {len(proj_items)} 个", "white"),
            ("  |  ", "dim"),
            ("Roots : ", "bold cyan"),
            (f"扫描根目录 {len(root_items)} 个", "white"),
        )
        if not REGISTRY_FILE.exists():
            summary_line.append("  (未初始化)", style="dim")
        ws_lines.append(summary_line)

        if not proj_items and not root_items:
            ws_lines.append(Text("  (暂无登记项目，可在对话中让 AI 调用 add_project 添加)", style="dim"))
        else:
            for alias, raw_path in proj_items[:_MAX_LISTED_ITEMS]:
                ok_dir = _is_existing_dir(raw_path)
                badge = ("[OK]   ", "green") if ok_dir else ("[MISS] ", "red")
                ws_lines.append(
                    Text.assemble(
                        ("  * ", "dim"),
                        badge,
                        (f"{_truncate_text(alias, 18)}", "bold white"),
                        (" -> ", "dim"),
                        (_truncate_text(raw_path.strip(), 38), "dim"),
                    )
                )
            if len(proj_items) > _MAX_LISTED_ITEMS:
                ws_lines.append(
                    Text(f"  ... 另有 {len(proj_items) - _MAX_LISTED_ITEMS} 个已登记项目", style="dim")
                )

            if root_items:
                shown_roots = ", ".join(_truncate_text(r.strip(), 26) for r in root_items[:2])
                extra_roots = f" (+{len(root_items) - 2})" if len(root_items) > 2 else ""
                ws_lines.append(
                    Text.assemble(
                        ("  [ROOT] ", "cyan"),
                        (f"{shown_roots}{extra_roots}", "dim"),
                    )
                )

    content = Group(
        Align.center(logo_text),
        "",
        Align.center(subtitle),
        Rule(style="dim", characters="-"),
        env_table,
        Rule(style="dim", characters="-"),
        *ws_lines,
    )

    return Panel(
        content,
        title="[bold cyan] LOCAL REPO MCP [/bold cyan]",
        subtitle="[dim]stderr UI | stdout reserved for JSON-RPC[/dim]",
        box=box.SQUARE,
        border_style="cyan",
        padding=(1, 2),
        width=80,
    )


def print_startup_banner(
    server_name: str = "local-repo-review",
    tool_count: int = 8,
) -> None:
    """Render startup banner strictly to stderr; never interfere with stdio JSON-RPC."""
    try:
        console = Console(stderr=True, highlight=False)
        panel = build_startup_banner(server_name=server_name, tool_count=tool_count)
        console.print()
        console.print(panel)
        console.print()
    except Exception:
        # Banner rendering is strictly cosmetic and must never abort MCP startup.
        pass
