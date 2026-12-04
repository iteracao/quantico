param([Parameter(Mandatory)][string]$Application,[Parameter(Mandatory)][string]$OpenSsl)
$ErrorActionPreference='Stop'
$versionText=& $OpenSsl version
if($LASTEXITCODE -ne 0 -or $versionText -notmatch '^OpenSSL (\d+\.\d+\.\d+)'){throw 'Cannot determine OpenSSL worker version.'}
$version=$Matches[1]
foreach($operation in 'CloseParentPipe','TerminateWorker'){
    $start=[Diagnostics.ProcessStartInfo]::new($Application)
    $start.Arguments='--openssl-worker "'+$OpenSsl+'" '+$version+' ECDSA'
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.RedirectStandardInput=$true
    $start.RedirectStandardOutput=$true
    $p=[Diagnostics.Process]::Start($start)
    try{
        $read=$p.StandardOutput.ReadLineAsync()
        if(!$read.Wait(18000) -or !$read.Result){throw 'Desktop worker did not report readiness.'}
        $port=($read.Result | ConvertFrom-Json).Port
        if($port -lt 1){throw 'Desktop worker did not bind a loopback port.'}
        if($operation -eq 'CloseParentPipe'){$p.StandardInput.Close()} else {$p.Kill()}
        if(!$p.WaitForExit(5000)){throw 'Desktop worker did not terminate.'}
        if($operation -eq 'CloseParentPipe' -and $p.ExitCode -ne 130){throw 'Desktop worker did not recognize parent-pipe closure.'}
        $probe=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,[int]$port)
        $probe.ExclusiveAddressUse=$true
        try{$probe.Start()}finally{$probe.Stop()}
    }finally{
        if(!$p.HasExited){$p.Kill();$p.WaitForExit()}
        $p.Dispose()
    }
}
Write-Host 'Desktop worker parent interruption, termination, restart and listener cleanup passed.'
