param([string]$Application, [string]$Workspace, [string]$Fixture, [switch]$DuringProbes)
$ErrorActionPreference = 'Stop'

# This helper runs in a dedicated Windows console. Children share only that console.
Add-Type @'
using System.Runtime.InteropServices;
public static class QuanticoAcceptanceConsole
{
    [DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(System.IntPtr handler, bool ignore);
    [DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint signal, uint group);
    [DllImport("kernel32.dll")] public static extern uint GetConsoleProcessList(uint[] ids, uint count);
    [DllImport("kernel32.dll")] public static extern bool FreeConsole();
    [DllImport("kernel32.dll")] public static extern bool AllocConsole();
    [DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow();
    [DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr window, int command);
}
'@
if ([QuanticoAcceptanceConsole]::GetConsoleProcessList([uint32[]]::new(1), 1) -ne 1) {
    [void][QuanticoAcceptanceConsole]::FreeConsole()
    if (![QuanticoAcceptanceConsole]::AllocConsole()) { exit 3 }
    [void][QuanticoAcceptanceConsole]::ShowWindow([QuanticoAcceptanceConsole]::GetConsoleWindow(), 0)
    if ([QuanticoAcceptanceConsole]::GetConsoleProcessList([uint32[]]::new(1), 1) -ne 1) { exit 3 }
}
$marker = Join-Path $Workspace 'cancel-ready'
if (!$DuringProbes) { $env:QUANTICO_ACCEPTANCE_CANCEL_MARKER = $marker }
$stdout = Join-Path $Workspace 'cancel.stdout.log'
$stderr = Join-Path $Workspace 'cancel.stderr.log'
$argsText = 'assess --full --openssl "' + $Fixture + '" --data-dir "' + (Join-Path $Workspace 'cancel-data') + '"'
$process = Start-Process -FilePath $Application -ArgumentList $argsText -NoNewWindow -PassThru `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr
$handle = $process.Handle
Set-Content -LiteralPath (Join-Path $Workspace 'cancel-process') $process.Id
try {
    if (![QuanticoAcceptanceConsole]::SetConsoleCtrlHandler([IntPtr]::Zero, $true)) { exit 3 }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $ready = if ($DuringProbes) { Select-String -LiteralPath $stdout -SimpleMatch 'Certificate profile' -Quiet }
            else { Test-Path -LiteralPath $marker }
        if ($ready) { break }
        Start-Sleep -Milliseconds 50
    } while (!$process.HasExited -and $timer.Elapsed.TotalSeconds -lt 15)
    if (!$ready -or $process.HasExited) { exit 1 }
    if (![QuanticoAcceptanceConsole]::GenerateConsoleCtrlEvent(0, 0)) { exit 3 }
    if (!$process.WaitForExit(10000) -or $process.ExitCode -ne 130) { exit 1 }
    exit 0
} finally {
    if (!$process.HasExited) {
        & taskkill.exe /PID $process.Id /T /F | Out-Null
        $process.WaitForExit(3000) | Out-Null
    }
    $process.Dispose()
}
