[CmdletBinding()]
param(
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$RsaThumbprint,
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$WindowsMldsaThumbprint,
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$OpenSslMldsaThumbprint,
    [string]$OpenSslPath = 'openssl.exe',
    [string]$PublicReportPath,
    [switch]$DecodeOnly,
    [string]$TracePath
)

$ErrorActionPreference = 'Stop'

function Read-U16($bytes, [int]$offset) {
    return ([int]$bytes[$offset] * 256 + [int]$bytes[$offset + 1])
}

function Read-Vector16($bytes, [int]$offset) {
    $length = Read-U16 $bytes $offset
    for ($i = $offset + 2; $i -lt ($offset + 2 + $length); $i += 2) {
        '0x{0:X4}' -f (Read-U16 $bytes $i)
    }
}

function Read-ClientHello([string]$path) {
    $hexLines = @(Get-Content -LiteralPath $path)
    $start = [Array]::FindIndex([string[]]$hexLines, [Predicate[string]]{ param($line) $line -match '^>>>.*ClientHello' })
    if ($start -lt 0) { throw 'No outgoing ClientHello in OpenSSL trace.' }

    $hex = for ($i = $start + 1; $i -lt $hexLines.Count -and $hexLines[$i] -match '^\s+(?:[0-9a-f]{2}\s*)+$'; $i++) {
        $hexLines[$i].Trim() -split '\s+'
    }
    $bytes = @($hex | ForEach-Object { [Convert]::ToByte($_, 16) })
    if ($bytes.Count -lt 42 -or $bytes[0] -ne 1) { throw 'Invalid ClientHello bytes.' }

    # Handshake header, legacy version, random and session ID.
    $offset = 39 + $bytes[38]
    $suites = @(Read-Vector16 $bytes $offset)
    $offset += 2 + (Read-U16 $bytes $offset)
    $offset += 1 + $bytes[$offset]  # Legacy compression methods.
    $end = $offset + 2 + (Read-U16 $bytes $offset)
    if ($end -ne $bytes.Count) { throw 'Unexpected ClientHello extension length.' }

    $extensions = @{}
    for ($offset += 2; $offset -lt $end; $offset += 4 + $length) {
        $type = Read-U16 $bytes $offset
        $length = Read-U16 $bytes ($offset + 2)
        if ($type -in 10,13,50) {
            $extensions[$type] = @(Read-Vector16 $bytes ($offset + 4)) -join ','
        }
    }

    [PSCustomObject]@{
        CipherSuites = $suites -join ','
        SupportedGroups = $extensions[10]
        SignatureAlgorithms = $extensions[13]
        SignatureAlgorithmsCert = if ($extensions.ContainsKey(50)) { $extensions[50] } else { 'absent' }
    }
}

if ($DecodeOnly) {
    if (-not $TracePath) { throw 'Specify -TracePath with -DecodeOnly.' }
    Read-ClientHello $TracePath
    return
}

if (-not ($RsaThumbprint -and $WindowsMldsaThumbprint -and $OpenSslMldsaThumbprint)) {
    throw 'Specify -RsaThumbprint, -WindowsMldsaThumbprint, and -OpenSslMldsaThumbprint.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this matrix from your elevated PowerShell session.'
}

$app = Join-Path $PSScriptRoot 'bin\Release\net10.0\QuantumDiagnostics.dll'
$dotnet = (Get-Command dotnet.exe -CommandType Application | Select-Object -First 1).Source
$openssl = (Get-Command $OpenSslPath -CommandType Application | Select-Object -First 1).Source
foreach ($file in @($app, $dotnet, $openssl)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing file - $file" }
}

$folder = Join-Path $PSScriptRoot ('tls-matrix-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$null = New-Item -ItemType Directory -Path $folder
Write-Host "Saving matrix logs to $folder"
$emptyInput = Join-Path $folder 'stdin.empty'
[IO.File]::WriteAllBytes($emptyInput, [byte[]]@())
@(
    "AdministratorToken=True Identity=$($identity.Name)"
    (& $openssl version)
    (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select-Object CurrentBuild,UBR | Out-String)
    'Configured Schannel groups:'
    (Get-TlsEccCurve)
    'Effective Schannel TLS cipher suites:'
    ((Get-TlsCipherSuite).Name)
) | Set-Content -Encoding utf8 (Join-Path $folder 'environment.log')

$certificates = @(
    @{ Name='rsa'; Thumbprint=$RsaThumbprint; Scheme='rsa_pss_rsae_sha256' }
    @{ Name='windows-mldsa'; Thumbprint=$WindowsMldsaThumbprint; Scheme='mldsa65' }
    @{ Name='openssl-mldsa'; Thumbprint=$OpenSslMldsaThumbprint; Scheme='mldsa65' }
)
foreach ($certificate in $certificates) {
    $nativeLog = Join-Path $folder ($certificate.Name + '-native.log')
    & $dotnet $app --native --thumbprint $certificate.Thumbprint | Set-Content -Encoding utf8 $nativeLog

    foreach ($group in 'X25519','secp256r1','secp384r1','X25519MLKEM768') {
        foreach ($suite in 'TLS_AES_128_GCM_SHA256','TLS_AES_256_GCM_SHA384') {
            $stem = Join-Path $folder "$($certificate.Name)-$group-$suite"
            $start = Get-Date
            $server = Start-Process -FilePath $dotnet -ArgumentList @('"' + $app + '"', '--thumbprint', $certificate.Thumbprint) -WindowStyle Hidden -RedirectStandardOutput "$stem-server.log" -RedirectStandardError "$stem-server-stderr.log" -PassThru
            $clientExit = $null
            $hello = $null
            $probeError = ''
            try {
                for ($i = 0; $i -lt 100 -and -not $server.HasExited; $i++) {
                    if (Select-String -LiteralPath "$stem-server.log" -SimpleMatch 'Listening on 127.0.0.1:9443' -Quiet) { break }
                    Start-Sleep -Milliseconds 100
                }
                if ($server.HasExited -or $i -eq 100) { throw 'Listener did not start.' }

                $clientArgs = @('s_client','-connect','127.0.0.1:9443','-servername','localhost','-tls1_3',
                    '-groups',$group,'-sigalgs',$certificate.Scheme,'-ciphersuites',$suite,'-brief','-msg','-state')
                $client = Start-Process -FilePath $openssl -ArgumentList $clientArgs -WindowStyle Hidden -RedirectStandardInput $emptyInput -RedirectStandardOutput "$stem-trace.log" -RedirectStandardError "$stem-client.log" -PassThru
                try {
                    $null = $client.Handle
                    if (-not $client.WaitForExit(20000)) { throw 'OpenSSL client timed out.' }
                    $clientExit = $client.ExitCode
                }
                finally {
                    if (-not $client.HasExited) { Stop-Process -Id $client.Id; $client.WaitForExit() }
                    $client.Dispose()
                }
                $hello = Read-ClientHello "$stem-trace.log"
            }
            catch {
                $probeError = $_.Exception.Message
            }
            finally {
                Start-Sleep -Milliseconds 850
                if (-not $server.HasExited) { Stop-Process -Id $server.Id; $server.WaitForExit() }
                $serverId = $server.Id
                $server.Dispose()
            }

            $events = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Schannel'; StartTime=$start; EndTime=(Get-Date)} -ErrorAction SilentlyContinue)
            $matchedEvents = @($events | Where-Object { $_.Message -match "\bPID:\s*$serverId\b" -or $_.ToXml() -match ('<Data Name=''CallerProcessId''>{0}</Data>' -f $serverId) })
            $matchedEvents | Format-List TimeCreated,Id,RecordId | Out-File -Encoding utf8 "$stem-events.log"
            $serverLines = Get-Content -LiteralPath "$stem-server.log"
            $result = [PSCustomObject]@{
                Authentication=$certificate.Name; Thumbprint=$certificate.Thumbprint; Group=$group; CipherSuite=$suite
                ServerPid=$serverId; ClientExit=$clientExit; HandshakeSucceeded=[bool]($serverLines -match 'Handshake succeeded')
                NativeError=([regex]::Matches(($serverLines -join ' '),'NativeErrorCode=(0x[0-9A-Fa-f]{8})') | ForEach-Object { $_.Groups[1].Value }) -join ','
                EventIds=($matchedEvents.Id -join ','); ClientHelloCipherSuites=$hello.CipherSuites
                SupportedGroups=$hello.SupportedGroups; SignatureAlgorithms=$hello.SignatureAlgorithms
                SignatureAlgorithmsCert=$hello.SignatureAlgorithmsCert; DiagnosticError=$probeError
            }
            $result | Export-Csv -Encoding utf8 -NoTypeInformation -Append (Join-Path $folder 'matrix.csv')
            Write-Host "$($certificate.Name) $group $suite success=$($result.HandshakeSucceeded) native=$($result.NativeError) $probeError"
        }
    }
}
Write-Host "Matrix saved to $folder"
if ($PublicReportPath) {
    $matrixPath = Join-Path $folder 'matrix.csv'
    $outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PublicReportPath)
    & $dotnet $app --export-public $matrixPath $outputPath
    if ($LASTEXITCODE -ne 0) { throw 'Public report export was blocked. Local evidence was preserved.' }
}
