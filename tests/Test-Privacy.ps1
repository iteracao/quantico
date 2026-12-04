$ErrorActionPreference = 'Stop'
$app = Join-Path (Split-Path $PSScriptRoot -Parent) 'bin/Release/net10.0/QuantumDiagnostics.dll'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('quantico-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $temp

function Assert($condition, [string]$reason) {
    if (-not $condition) { throw $reason }
}

function Invoke-Export([string]$inputFile, [string]$outputFile, [bool]$success) {
    $start = [Diagnostics.ProcessStartInfo]::new('dotnet')
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.Arguments = '"{0}" --export-public "{1}" "{2}"' -f $app,$inputFile,$outputFile
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEnd()
        $stderr = $process.StandardError.ReadToEnd()
        $process.WaitForExit()
        Assert (($process.ExitCode -eq 0) -eq $success) "Unexpected exit code $($process.ExitCode). $stdout $stderr"
        if (-not $success) {
            Assert ($stderr.Trim() -eq 'Public export blocked. Check the report schema, format, and output location.') 'The failure message was not generic.'
        }
    }
    finally {
        $process.Dispose()
    }
}

try {
    $thumb = 'A' * 40
    $container = 'te-37c78590-7445-4e56-82ad-53cc64e15500'
    $eventXml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>36874</EventID><Computer>EXAMPLE-HOST</Computer><Execution ProcessID="42424"/><Security UserID="S-1-5-21-555-666-777-1001"/></System><EventData><Data Name="KeyName">internal-container</Data><Binary>deadbeef</Binary></EventData><UserData><Private path="C:\Users\Synthetic"/></UserData></Event>'
    $case = [ordered]@{
        Authentication = 'windows-mldsa'
        Thumbprint = $thumb
        KeyContainerId = $container
        Group = 'X25519MLKEM768'
        CipherSuite = 'TLS_AES_256_GCM_SHA384'
        HandshakeSucceeded = $false
        NativeError = '0x80090331'
        OpenSslErrorCategory = 'AlgorithmRejected'
        OpenSslErrorCodes = '0x0A0000C1,0x0A000076'
        CapturedCipherSuite = '0x1302'
        CapturedClientCipherSuites = '0x1302,0x1301'
        SupportedGroups = '0x11EC'
        SignatureAlgorithms = '0x0905'
        SignatureAlgorithmsCert = 'absent'
        Algorithm = 'ML-DSA-65'
        Oid = '2.16.840.1.101.3.4.3.18'
        Component = 'schannel.dll'
        ComponentVersion = '10.0.26100.10068'
        Protocol = 'TLS 1.3'
        ComputerName = 'EXAMPLE-HOST'
        UserName = 'synthetic-user'
        Sid = 'S-1-5-21-555-666-777-1001'
        MachineGuid = '37c78590-7445-4e56-82ad-53cc64e15500'
        ServerPid = 42424
        IpAddress = '192.0.2.7'
        FilePath = 'C:\Users\Synthetic\Documents\trace.log'
        WindowsEventXml = $eventXml
        Events = @(@{ EventId = 36867; EventData = @{ nested = @{ Binary = 'deadbeef'; Account = 'synthetic-user' } } })
        DiagnosticError = 'synthetic-user at EXAMPLE-HOST'
    }

    $inputFile = Join-Path $temp 'evidence.json'
    @{ Cases = @($case, $case) } | ConvertTo-Json -Depth 10 | Set-Content -Encoding utf8 -LiteralPath $inputFile
    $before = (Get-FileHash $inputFile).Hash
    foreach ($extension in 'csv','json','md','html','txt') {
        $reportFile = Join-Path $temp "public.$extension"
        Invoke-Export $inputFile $reportFile $true
        $data = Get-Content -LiteralPath $reportFile -Raw
        foreach ($raw in @($thumb,$container,'synthetic-user','EXAMPLE-HOST','S-1-5-21','42424','192.0.2.7','C:\Users','deadbeef','internal-container')) {
            Assert (!$data.Contains($raw)) "Sensitive content leaked into $extension."
        }
        foreach ($expected in 'cert-1','key-1','X25519MLKEM768','0x80090331','0x0905','36874','36867','2.16.840.1.101.3.4.3.18','10.0.26100.10068','AlgorithmRejected','0x0A0000C1','0x1302') {
            Assert ($data.Contains($expected)) "Missing result in $extension."
        }
        Assert (([regex]::Matches($data,'cert-1')).Count -eq 2) 'The certificate alias was inconsistent.'
        Assert (([regex]::Matches($data,'key-1')).Count -eq 2) 'The container alias was inconsistent.'
        Invoke-Export $reportFile (Join-Path $temp "roundtrip-$extension.json") $true
    }
    Assert ((Get-FileHash $inputFile).Hash -eq $before) 'Original evidence changed.'

    $mixed = Join-Path $temp 'mixed.json'
    $mixedReport = Join-Path $temp 'mixed-public.json'
    ConvertTo-Json -InputObject @(@{ Certificate = 'cert-1' }, @{ Thumbprint = $thumb }) | Set-Content -LiteralPath $mixed
    Invoke-Export $mixed $mixedReport $true
    $mixedRows = ConvertFrom-Json (Get-Content -LiteralPath $mixedReport -Raw)
    Assert ($mixedRows[0].Certificate -ne $mixedRows[1].Certificate) 'An imported alias collided with a new certificate alias.'

    $matrix = Join-Path $temp 'matrix.csv'
    [pscustomobject]@{Authentication='rsa';Thumbprint=$thumb;ServerPid=42424;Group='X25519';HandshakeSucceeded=$true} |
        Export-Csv -Encoding utf8 -NoTypeInformation -LiteralPath $matrix
    Invoke-Export $matrix (Join-Path $temp 'matrix-public.json') $true
    $shortOid = Join-Path $temp 'oid.json'
    '[{"Oid":"2.5.29.17"},{"Oid":"","Algorithm":"ML-DSA-65"}]' | Set-Content -LiteralPath $shortOid
    Invoke-Export $shortOid (Join-Path $temp 'oid-public.json') $true

    $blocked = Join-Path $temp 'blocked-output.json'
    $reject = Join-Path $temp 'reject.json'
    $invalid = @(
        '[{"Group":"X25519","Unknown":"synthetic-user"}]',
        '[{"Group":"X25519","Password":"fictional"}]',
        '[{"Group":"X25519","ComponentVersion":"192.0.2.7"}]',
        '[{"Group":"X25519","Token":"fictional"}]',
        '[{"Group":"X25519","KeyContainer":"token=fictional"}]',
        '[{"Group":"X25519","PrivateKey":"fictional"}]',
        '[{"OpenSslErrorCodes":"0x0A0000C1,provider path"}]',
        '[{"OpenSslErrorCategory":"native debug payload"}]',
        '[{"Group":"X25519","Group":"secp256r1"}]',
        '[{"Group":"=HYPERLINK(1)"}]',
        '[{"Group":"X25519","Events":[{"EventId":36874,"Unknown":{"Computer":"EXAMPLE-HOST"}}]}]',
        '[{"Group":"X25519","WindowsEventXml":"<!DOCTYPE Event [<!ENTITY probe SYSTEM ''file:///private.txt''>]>"}]'
    )
    foreach ($payload in $invalid) {
        Set-Content -LiteralPath $reject -Value $payload -Encoding utf8
        Invoke-Export $reject $blocked $false
        Assert (!(Test-Path -LiteralPath $blocked)) 'Blocked export created a report.'
    }

    $invalidHtml = Join-Path $temp 'reject.html'
    '<html><body onload="token=synthetic"><table><tr><th>Group</th></tr><tr><td>X25519</td></tr></table></body></html>' |
        Set-Content -LiteralPath $invalidHtml
    Invoke-Export $invalidHtml $blocked $false
    $absent = Join-Path $temp 'absent.md'
    'Free-form Markdown from private evidence' | Set-Content -LiteralPath $absent
    Invoke-Export $absent $blocked $false
    Invoke-Export $inputFile $inputFile $false
    Assert ((Get-FileHash $inputFile).Hash -eq $before) 'A blocked overwrite changed the evidence.'
    Write-Host 'Privacy tests passed.'
}
finally {
    Get-ChildItem -LiteralPath $temp -File | Remove-Item
    Remove-Item -LiteralPath $temp
}
