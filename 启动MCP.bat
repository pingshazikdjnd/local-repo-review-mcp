@echo off
chcp 65001 >nul
title MCP SuperAssistant 本地代理

:: 自动切换到当前脚本所在目录，确保能找到同目录下的 config.json
cd /d "%~dp0"

:: 关闭本窗口的快速编辑模式，防止选中文字暂停控制台输出导致代理进程卡死
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0disable-quickedit.ps1"

set "PROXY_PKG=@srbhptl39/mcp-superassistant-proxy@0.1.9"
set "PROXY_RUNNER="

where pnpm >nul 2>nul
if not errorlevel 1 (
    set "PROXY_RUNNER=pnpm dlx"
) else (
    where npx >nul 2>nul
    if not errorlevel 1 (
        set "PROXY_RUNNER=npx -y"
    ) else (
        echo [错误] 未检测到 pnpm 或 npx，请先安装 Node.js 20+（推荐同时安装 pnpm）！
        echo.
        pause
        exit /b 1
    )
)

if not exist "config.json" (
    echo [错误] 当前目录下找不到 config.json！
    echo 请确保此脚本与 config.json 放在同一个文件夹内。
    echo.
    pause
    exit /b 1
)

:: 仅当 config.json 使用 uv 启动时才校验 uv（pip 兜底用户改回 python 后仍可直接双击启动）
findstr /R /I /C:"\"command\" *: *\"uv\"" /C:"\"command\" *: *\"uv\.exe\"" "config.json" >nul 2>nul
if not errorlevel 1 (
    where uv >nul 2>nul
    if errorlevel 1 (
        echo [错误] config.json 配置了 uv 启动，但未检测到 uv，请先安装 uv（https://docs.astral.sh/uv/）！
        echo.
        pause
        exit /b 1
    )
)

echo ==================================================
echo 正在启动本地 MCP 代理 (Streamable HTTP: localhost:3006/mcp)
echo 运行方式: %PROXY_RUNNER% %PROXY_PKG%
echo 使用期间请勿关闭此窗口，按 Ctrl+C 可停止服务
echo ==================================================
echo.

call %PROXY_RUNNER% %PROXY_PKG% --config ./config.json --outputTransport streamableHttp

echo.
echo [提示] 代理已退出或启动异常，请检查上方日志。
pause
