[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$WindowsMldsaThumbprint,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$OpenSslMldsaThumbprint,
    [string]$OpenSslPath = 'openssl.exe'
)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from your elevated PowerShell session.'
}

$app = Join-Path $PSScriptRoot 'bin\Release\net10.0\QuantumDiagnostics.dll'
$dotnet = (Get-Command dotnet.exe -CommandType Application | Select-Object -First 1).Source
$openssl = (Get-Command $OpenSslPath -CommandType Application | Select-Object -First 1).Source
foreach ($path in @($app, $dotnet, $openssl)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "File missing - $path" }
}

$folder = Join-Path $PSScriptRoot ('tls-results-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$null = New-Item -ItemType Directory -Path $folder
$cases = [ordered]@{
    'windows-mldsa' = $WindowsMldsaThumbprint
    'openssl-mldsa' = $OpenSslMldsaThumbprint
}
foreach ($name in $cases.Keys) {
    $serverLog = Join-Path $folder "$name-server.log"
    $serverErrors = Join-Path $folder "$name-server-stderr.log"
    $clientLog = Join-Path $folder "$name-client.log"
    $server = Start-Process -FilePath $dotnet -ArgumentList @('"' + $app + '"', '--thumbprint', $cases[$name]) -WindowStyle Hidden -RedirectStandardOutput $serverLog -RedirectStandardError $serverErrors -PassThru
    try {
        $ready = $false
        for ($attempt = 0; $attempt -lt 100 -and -not $server.HasExited; $attempt++) {
            if (Select-String -LiteralPath $serverLog -SimpleMatch 'Listening on 127.0.0.1:9443' -Quiet) {
                $ready = $true
                break
            }
            Start-Sleep -Milliseconds 100
        }
        if (-not $ready) {
            'Listener did not start. See the server logs.' | Tee-Object -FilePath $clientLog
            continue
        }

        # Windows PowerShell can wrap native stderr in ErrorRecords, including successful OpenSSL diagnostics.
        $ErrorActionPreference = 'Continue'
        try {
            '' | & $openssl s_client -connect 127.0.0.1:9443 -servername localhost -tls1_3 -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 -sigalgs mldsa65 -brief 2>&1 |
                ForEach-Object { "$_" } | Tee-Object -FilePath $clientLog
            "OpenSSL exit code: $LASTEXITCODE" | Add-Content -LiteralPath $clientLog
        }
        finally {
            $ErrorActionPreference = 'Stop'
        }
        for ($attempt = 0; $attempt -lt 30 -and -not $server.HasExited; $attempt++) {
            if (Select-String -LiteralPath $serverLog -Pattern 'Handshake succeeded|NativeErrorCode=|Timed out' -Quiet) { break }
            Start-Sleep -Milliseconds 100
        }
    }
    finally {
        if (-not $server.HasExited) { Stop-Process -Id $server.Id; $server.WaitForExit() }
        $server.Dispose()
    }
}
Write-Host "Logs saved to $folder"
