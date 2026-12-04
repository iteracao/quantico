[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$OpenSsl,
    [string]$Edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
)

$ErrorActionPreference = 'Stop'
$packagePath = (Resolve-Path -LiteralPath $Package).Path
$openSslPath = (Resolve-Path -LiteralPath $OpenSsl).Path
$edgePath = (Resolve-Path -LiteralPath $Edge).Path
$workspace = Join-Path ([IO.Path]::GetTempPath()) ('quantico-acceptance-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $workspace | Out-Null
$app = Join-Path $workspace 'app'
$data = Join-Path $workspace 'data'
$profile = Join-Path $workspace 'browser'
Expand-Archive -LiteralPath $packagePath -DestinationPath $app
Write-Host "Local acceptance workspace: $workspace"

function Read-WorkerMessage([Diagnostics.Process]$Worker) {
    $read = $Worker.StandardOutput.ReadLineAsync()
    if (!$read.Wait(18000) -or !$read.Result) { throw 'Packaged worker did not report a result.' }
    return ($read.Result | ConvertFrom-Json)
}

function Test-Worker([string]$Version, [string]$Step) {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $app 'Quantico.exe'))
    $start.Arguments = '--openssl-worker "' + $openSslPath + '" ' + $Version + ' ECDSA'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $worker = [Diagnostics.Process]::Start($start)
    try {
        $ready = Read-WorkerMessage $worker
        if ($Step -eq 'version-mismatch') {
            if ($ready.Port -ne 0 -or $ready.Category -ne 'RuntimeCompatibility' -or
                !$worker.WaitForExit(3000) -or $worker.ExitCode -eq 0) { throw 'The worker accepted a mismatched runtime.' }
            return
        }
        if ($ready.Port -lt 1) { throw 'The isolated server did not start.' }
        if ($Step -eq 'interrupt') {
            $worker.Kill()
            if (!$worker.WaitForExit(3000)) { throw 'The interrupted worker did not terminate.' }
            return
        }
        $peer = [Net.Sockets.TcpClient]::new()
        try {
            $peer.Connect([Net.IPAddress]::Loopback, $ready.Port)
            $invalidProtocol = [Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.0`r`n`r`n")
            $peer.GetStream().Write($invalidProtocol, 0, $invalidProtocol.Length)
            $failure = Read-WorkerMessage $worker
            if ($failure.Success -or $failure.Category -ne 'TlsProtocol' -or
                $failure.Codes -cnotmatch '^0x[0-9A-F]{8}(?:,0x[0-9A-F]{8}){0,7}$') {
                throw 'The worker did not return classified numeric OpenSSL errors.'
            }
        } finally { $peer.Dispose() }
    } finally {
        if (!$worker.HasExited) { $worker.StandardInput.Close() }
        if (!$worker.WaitForExit(3000)) { $worker.Kill(); $worker.WaitForExit() }
        $worker.Dispose()
    }
}

Push-Location -LiteralPath $app
try {
    & .\Quantico.exe --version
    if ($LASTEXITCODE -ne 0) { throw 'Packaged version check failed.' }
    $versionOutput = & $openSslPath version
    if ($LASTEXITCODE -ne 0 -or $versionOutput -notmatch '^OpenSSL (\d+\.\d+\.\d+)') { throw 'OpenSSL version is unavailable.' }
    $version = $Matches[1]
    Test-Worker '0.0.0' 'version-mismatch'
    Test-Worker $version 'interrupt'
    Test-Worker $version 'protocol-error'
    Write-Host 'Packaged worker compatibility, interruption, and native error checks passed.'
    & .\Quantico.exe assess --full --openssl $openSslPath --data-dir $data
    if ($LASTEXITCODE -notin 0, 1) { throw "Packaged assessment failed with exit $LASTEXITCODE." }
    $snapshot = Get-ChildItem (Join-Path $data 'local-evidence') -Recurse -Filter 'assessment.json' | Select-Object -First 1
    $rows = Get-Content -LiteralPath $snapshot.FullName -Raw | ConvertFrom-Json
    $rsa = @($rows | Where-Object {
        $_.Test -eq 'TlsHandshake' -and $_.Algorithm -eq 'RSA' -and $_.NegotiatedGroup -eq '0x001D'
    })
    foreach ($server in 'Schannel', 'OpenSSL') {
        $positive = @($rows | Where-Object {
            $_.Test -eq 'TlsHandshake' -and $_.Algorithm -eq 'ECDSA' -and $_.TlsServer -eq $server -and
            $_.NegotiatedGroup -eq '0x001D' -and $_.NegotiatedCipherSuite -eq '0x1302' -and
            $_.CapturedCipherSuite -eq '0x1302' -and $_.ServerCipherSuite -eq '0x1302' -and $_.Status -eq 'PASS'
        })
        if ($positive.Count -eq 0) { throw "The ECDSA AES-256 positive control did not pass for $server." }
        $aes128 = @($rsa | Where-Object {
            $_.TlsServer -eq $server -and $_.CipherSuite -eq 'TLS_AES_128_GCM_SHA256' -and
            $_.NegotiatedCipherSuite -and $_.CapturedCipherSuite -and $_.ServerCipherSuite
        })
        if ($aes128.Count -eq 0) { throw "RSA AES-128 evidence is missing for $server." }
        foreach ($sample in $aes128) {
            if ($sample.Status -eq 'PASS' -and
                ($sample.NegotiatedCipherSuite -ne '0x1301' -or $sample.CapturedCipherSuite -ne '0x1301' -or
                $sample.ServerCipherSuite -ne '0x1301' -or
                $sample.CapturedClientCipherSuites -ne $sample.ClientHelloCipherSuites)) {
                throw "The package passed an RSA AES-128 probe without corroboration for $server."
            }
        }
    }
    $local = Join-Path $snapshot.Directory.FullName 'assessment.html'
    $public = Get-ChildItem (Join-Path $data 'public-reports') -Filter '*.html' | Select-Object -First 1
    if (!$public) { throw 'The packaged assessment did not produce its sanitized dashboard.' }
} finally {
    Pop-Location
}

$browser = Start-Process -FilePath $edgePath -ArgumentList @(
    '--headless=new', '--disable-gpu', '--disable-background-networking', '--disable-sync',
    '--no-first-run', '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0',
    ('--user-data-dir="' + $profile + '"'), 'about:blank'
) -WindowStyle Hidden -PassThru

$socket = [Net.WebSockets.ClientWebSocket]::new()
$deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(60))
$script:cdpId = 0
function Invoke-Cdp([string]$Method, [hashtable]$Parameters = @{}) {
    $id = ++$script:cdpId
    $bytes = [Text.Encoding]::UTF8.GetBytes((@{ id = $id; method = $Method; params = $Parameters } | ConvertTo-Json -Compress -Depth 6))
    $socket.SendAsync([ArraySegment[byte]]::new($bytes), [Net.WebSockets.WebSocketMessageType]::Text, $true, $deadline.Token).GetAwaiter().GetResult() | Out-Null
    $buffer = [byte[]]::new(8192)
    while ($true) {
        $message = [IO.MemoryStream]::new()
        try {
            do {
                $frame = $socket.ReceiveAsync([ArraySegment[byte]]::new($buffer), $deadline.Token).GetAwaiter().GetResult()
                if ($frame.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) { throw 'Browser closed the CDP connection.' }
                $message.Write($buffer, 0, $frame.Count)
            } until ($frame.EndOfMessage)
            $response = [Text.Encoding]::UTF8.GetString($message.ToArray()) | ConvertFrom-Json
        } finally { $message.Dispose() }
        if ($response.id -eq $id) {
            if ($response.error) { throw "Browser command failed: $Method" }
            return $response.result
        }
    }
}

try {
    $portFile = Join-Path $profile 'DevToolsActivePort'
    while (!(Test-Path -LiteralPath $portFile)) {
        if ($browser.HasExited -or $deadline.IsCancellationRequested) { throw 'Edge did not start a dedicated debugging instance.' }
        Start-Sleep -Milliseconds 200
    }
    $port = [int](Get-Content -LiteralPath $portFile -TotalCount 1)
    $tab = Invoke-RestMethod -Uri "http://127.0.0.1:$port/json/new?about:blank" -Method Put -TimeoutSec 5
    if (!$tab.webSocketDebuggerUrl) { throw 'Edge did not return a page debugging endpoint.' }
    $socket.ConnectAsync([uri]$tab.webSocketDebuggerUrl, $deadline.Token).GetAwaiter().GetResult() | Out-Null
    Invoke-Cdp 'Network.enable' | Out-Null
    Invoke-Cdp 'Network.emulateNetworkConditions' @{ offline = $true; latency = 0; downloadThroughput = 0; uploadThroughput = 0 } | Out-Null
    foreach ($path in $local, $public.FullName) {
        $url = ([uri]$path).AbsoluteUri
        $quotedUrl = ConvertTo-Json -InputObject $url -Compress
        Invoke-Cdp 'Page.navigate' @{ url = $url } | Out-Null
        $ready = $false
        while (!$ready -and !$deadline.IsCancellationRequested) {
            $result = Invoke-Cdp 'Runtime.evaluate' @{ expression = "location.href === $quotedUrl && document.readyState === 'complete'"; returnByValue = $true }
            $ready = $result.result.value -eq $true
            if (!$ready) { Start-Sleep -Milliseconds 100 }
        }
        if (!$ready) { throw 'Dashboard failed to load from disk while offline.' }
        $result = Invoke-Cdp 'Runtime.evaluate' @{ returnByValue = $true; expression = @'
(() => {
    const table = document.querySelector('#tls-table');
    const input = document.querySelector('input[data-filter="tls-table"]');
    const body = table.tBodies[0];
    const total = body.rows.length;
    const visible = () => [...body.rows].filter(row => !row.hidden).length;
    input.value = 'ml-dsa-65 schannel';
    input.dispatchEvent(new Event('input'));
    const filtered = visible();
    input.value = 'no-matching-profile-here';
    input.dispatchEvent(new Event('input'));
    const empty = visible() === 0;
    input.value = '';
    input.dispatchEvent(new Event('input'));
    const head = table.querySelector('th button');
    const values = () => [...body.rows].map(row => row.cells[0].textContent.trim());
    const ordered = (direction) => values().every((value, i, rows) =>
        i === 0 || direction * rows[i-1].localeCompare(value, undefined, { numeric: true }) <= 0);
    head.click();
    const ascending = ordered(1) && head.closest('th').getAttribute('aria-sort') === 'ascending';
    head.click();
    const descending = ordered(-1) && head.closest('th').getAttribute('aria-sort') === 'descending';
    const details = body.querySelector('details');
    const summary = details.querySelector('summary');
    summary.click();
    const expanded = details.open && details.querySelector('dl').getBoundingClientRect().height > 0;
    summary.click();
    return {
        filtered: filtered > 0 && filtered < total && empty && visible() === total,
        sorted: ascending && descending,
        details: expanded && !details.open,
        offline: location.protocol === 'file:' && !navigator.onLine &&
            !performance.getEntriesByType('resource').some(item => /^https?:/.test(item.name))
    };
})()
'@ }
        foreach ($check in 'filtered', 'sorted', 'details', 'offline') {
            if ($result.result.value.$check -ne $true) { throw "Dashboard browser check failed: $check" }
        }
        Write-Host ('Browser checks passed for ' + [IO.Path]::GetFileName($path))
    }
    try { Invoke-Cdp 'Browser.close' | Out-Null }
    catch [Net.WebSockets.WebSocketException] { }
} finally {
    $socket.Dispose()
    $deadline.Dispose()
    if (!$browser.HasExited) { $browser.WaitForExit(3000) | Out-Null }
    if (!$browser.HasExited) { Stop-Process -Id $browser.Id }
    $browser.Dispose()
}
