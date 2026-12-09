# 关闭当前控制台窗口的“快速编辑模式”（只影响本窗口）
# Windows 在选中文字时会暂停控制台输出；本 MCP 代理每处理一个请求都会写日志，
# 一旦输出被暂停，进程会被阻塞、HTTP 请求全部无响应。这里从源头禁用该行为。
$sig = @"
using System;
using System.Runtime.InteropServices;
public static class QuickEditCtl {
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr GetStdHandle(int n);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetConsoleMode(IntPtr h, out uint mode);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleMode(IntPtr h, uint mode);
}
"@
try { Add-Type -TypeDefinition $sig -ErrorAction Stop } catch { exit 0 }

$handle = [QuickEditCtl]::GetStdHandle(-10)   # STD_INPUT_HANDLE
$mode = [uint32]0
if (-not [QuickEditCtl]::GetConsoleMode($handle, [ref]$mode)) {
    # 标准句柄不可用时，尝试直接打开当前控制台输入缓冲区（GENERIC_READ|GENERIC_WRITE = 3221225472）
    $handle = [QuickEditCtl]::CreateFileW("CONIN$", [uint32]3221225472, [uint32]3, [IntPtr]::Zero, [uint32]3, [uint32]0, [IntPtr]::Zero)
    if ($handle -eq [IntPtr]::Zero -or $handle.ToInt64() -eq -1) { exit 0 }
    if (-not [QuickEditCtl]::GetConsoleMode($handle, [ref]$mode)) { exit 0 }
}

# 清除 ENABLE_QUICK_EDIT_MODE(0x40)，并确保 ENABLE_EXTENDED_FLAGS(0x80) 开启，否则修改可能被忽略
$newMode = [uint32](($mode -bor 0x80) -band 0xFFFFFFBF)
[QuickEditCtl]::SetConsoleMode($handle, $newMode) | Out-Null
exit 0