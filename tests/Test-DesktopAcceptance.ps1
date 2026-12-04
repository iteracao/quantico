
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$Package,
    [string]$OpenSsl,
    [string]$Screenshot,
    [switch]$NonInteractive,
    [switch]$Retain,
    [string]$ReportDirectory,
    [string]$CliApplication
)
$ErrorActionPreference = 'Stop'
$version = ([xml](Get-Content -Raw (Join-Path $PSScriptRoot '../Directory.Build.props'))).Project.PropertyGroup.Version
if ($version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:-preview\.[0-9]+)?$') { throw 'Expected desktop release version is missing.' }
if (!$ReportDirectory) { $ReportDirectory = Join-Path (Split-Path $PSScriptRoot) 'local-evidence' }
$runId = 'quantico-acceptance-desktop-' + [guid]::NewGuid().ToString('N')
$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$workspace = Join-Path $temp $runId
$report = Join-Path $ReportDirectory $runId
New-Item -ItemType Directory -Path $workspace,$report -Force | Out-Null
$commit = git -C (Split-Path $PSScriptRoot) rev-parse HEAD
if ($LASTEXITCODE -or $commit -notmatch '^[a-f0-9]{40}$') { throw 'Cannot identify the expected Git revision.' }
$results = [Collections.Generic.List[object]]::new()
$interactive = !$NonInteractive -and [Environment]::UserInteractive
if ($interactive) { Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes }
if ($OpenSsl) { $OpenSsl = (Resolve-Path -LiteralPath $OpenSsl).Path }
$workerHelper = Join-Path $PSScriptRoot 'Test-PackagedAcceptance.ps1'

function Check($id, [scriptblock]$action, $skip = '') {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $summary = 'PASS'
    $detail = 'Verified.'
    if ($skip) { $summary = 'SKIP'; $detail = $skip }
    else {
        try { & $action | Out-Host }
        catch {
            $summary = 'FAIL'
            $detail = 'Assertion failed. See the retained local test log.'
            $_ | Out-String | Add-Content -LiteralPath (Join-Path $workspace 'failures.log')
        }
    }
    $results.Add([pscustomobject]@{ id=$id; status=$summary; durationMs=$timer.ElapsedMilliseconds; detail=$detail })
    Write-Host "[$summary] $id $detail"
    return ($summary -eq 'PASS')
}

function Wait-Until([scriptblock]$condition, [string]$description, [int]$seconds=40) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $value = & $condition
        if ($value) { return $value }
        Start-Sleep -Milliseconds 100
    } while ($timer.Elapsed.TotalSeconds -lt $seconds)
    throw "Timeout: $description"
}
function Get-Window([Diagnostics.Process]$process) {
    $process.Refresh()
    if ($process.HasExited) { throw "Desktop exited with $($process.ExitCode)." }
    if ($process.MainWindowHandle -ne 0) {
        [Windows.Automation.AutomationElement]::FromHandle($process.MainWindowHandle)
    }
}
function Find-Element([Windows.Automation.AutomationElement]$root, [string]$id) {
    if (!$root) { return }
    $condition = [Windows.Automation.PropertyCondition]::new(
        [Windows.Automation.AutomationElement]::AutomationIdProperty, $id)
    $root.FindFirst([Windows.Automation.TreeScope]::Descendants, $condition)
}
function Find-Modal($process, $id) {
    $condition = [Windows.Automation.PropertyCondition]::new(
        [Windows.Automation.AutomationElement]::ProcessIdProperty, [int]$process.Id)
    foreach ($top in [Windows.Automation.AutomationElement]::RootElement.FindAll([Windows.Automation.TreeScope]::Children, $condition)) {
        $match = Find-Element $top $id
        if ($match) { return $match }
    }
}
function Invoke-Button($element) {
    $pattern = $element.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern)
    $pattern.Invoke()
}
function Invoke-At($process, $id) {
    $e = Wait-Until { $control=Find-Element (Get-Window $process) $id; if($control -and $control.Current.IsEnabled -and !$control.Current.IsOffscreen){$control} } "enabled $id"
    Invoke-Button $e
}
function Select-Nav($process, $id) {
    $e = Wait-Until { Find-Element (Get-Window $process) $id } $id
    $e.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
}
function Status($process, $pattern, $seconds=70) {
    Wait-Until {
        $e=Find-Element (Get-Window $process) 'OperationStatus'
        if ($e -and $e.Current.Name -match $pattern) { $e.Current.Name }
    } "status $pattern" $seconds
}
function Close-Gui($process) {
    try {
        if (!$process.HasExited) {
            [void]$process.CloseMainWindow()
            if (!$process.WaitForExit(15000)) { throw 'Desktop shutdown exceeded the graceful cancellation deadline.' }
        }
        if ($process.ExitCode -ne 0) { throw "Desktop shutdown exit $($process.ExitCode)." }
    } finally { if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }; $process.Dispose() }
}
function Start-Gui($exe, $data, [bool]$native, [string]$peer = $OpenSsl) {
    $line='--temporary-preferences --workspace "'+$data+'"'
    if ($native) { $line += ' --native-only' }
    elseif ($peer) { $line += ' --openssl "'+$peer+'"' }
    $process = Start-Process -FilePath $exe -ArgumentList $line -WorkingDirectory (Split-Path $exe) -PassThru
    $handle = $process.Handle
    return $process
}
function Snapshot-Resources {
    [string[]]$inventory = & certutil.exe -user -csp 'Microsoft Software Key Storage Provider' -key
    if ($LASTEXITCODE) { throw 'Current-user CNG inventory unavailable.' }
    $keys = [regex]::Matches(($inventory -join ' '), 'QUANTICO-lab-[0-9a-f]{32}') | ForEach-Object Value
    $certs = foreach($location in 'CurrentUser','LocalMachine') {
        foreach($name in 'My','Root') {
            $store=[Security.Cryptography.X509Certificates.X509Store]::new($name,$location)
            try {
                $store.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
                $store.Certificates | ForEach-Object { "$location/$name/$($_.Thumbprint)" }
            } finally { $store.Dispose() }
        }
    }
    return ((@($keys)+@($certs)) | Sort-Object -Unique) -join ','
}
function Capture-Window($process,$file) {
    Add-Type -AssemblyName System.Drawing
    $a=Get-Window $process
    $bounds=$a.Current.BoundingRectangle
    $bitmap=[Drawing.Bitmap]::new([int]$bounds.Width,[int]$bounds.Height)
    $graphics=[Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.CopyFromScreen([int]$bounds.X,[int]$bounds.Y,0,0,$bitmap.Size)
        $bitmap.Save($file,[Drawing.Imaging.ImageFormat]::Png)
    } finally { $graphics.Dispose(); $bitmap.Dispose() }
}

try {
    foreach ($inputPackage in $Package) {
        $zip=(Resolve-Path -LiteralPath $inputPackage).Path
        $name=[IO.Path]::GetFileNameWithoutExtension($zip)
        $location=Join-Path $workspace $name
        $exe=Join-Path $location 'Quantico.Desktop.exe'
        $built=Check "$name.Package" {
            $sum=(Get-Content -LiteralPath "$zip.sha256" -Raw).Trim()
            if($sum -notmatch '^[a-fA-F0-9]{64}$' -or (Get-FileHash -LiteralPath $zip).Hash -ne $sum){ throw 'Package checksum mismatch.' }
            Expand-Archive -LiteralPath $zip -DestinationPath $location
            $unexpected = Get-ChildItem -LiteralPath $location -File -Recurse -Force | Where-Object {
                $relative = $_.FullName.Substring($location.Length + 1)
                $relative -match '(?i)(^|[\\/])(?:local-evidence|public-reports|obj|bin|\.git|\.vs)(?:[\\/]|$)|\.(?:pdb|cs|ps1|zip|log|pfx|p12|pem|pcapng?|evtx)$'
            }
            if ($unexpected) { throw 'Package contains development artifacts or private evidence.' }
            $stdout=Join-Path $location 'version.log'
            $proc=Start-Process $exe -ArgumentList '--version --full' -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdout
            $handle=$proc.Handle
            try {
                if(!$proc.WaitForExit(10000) -or $proc.ExitCode -ne 0 -or (Get-Content $stdout -Raw).Trim() -cne "QUANTICO $version | build $commit") { throw 'Packaged version or exact Git revision did not match.' }
            } finally { if(!$proc.HasExited){$proc.Kill()}; $proc.Dispose() }
            foreach ($notice in 'LICENSE','QUICK-START.md','THIRD-PARTY-NOTICES.md','third-party-notices/INDEX.txt',
                'third-party-notices/dotnet-host-LICENSE.txt','third-party-notices/dotnet-host-ThirdPartyNotices.txt',
                'third-party-notices/dotnet-host-version.txt','third-party-notices/Avalonia-NOTICE.md',
                'third-party-notices/Native-Licenses.md','third-party-notices/SkiaSharp.NativeAssets.Win32-3.119.4-THIRD-PARTY-NOTICES.txt',
                'third-party-notices/HarfBuzzSharp.NativeAssets.Win32-8.3.1.3-THIRD-PARTY-NOTICES.txt') {
                if (!(Test-Path -LiteralPath (Join-Path $location $notice) -PathType Leaf)) { throw "Package notice missing: $notice" }
            }
            if ($name -like '*self-contained' -and !(Get-ChildItem (Join-Path $location 'third-party-notices') -Filter 'dotnet-10.*-THIRD-PARTY-NOTICES.txt')) {
                throw 'Self-contained runtime notices are missing.'
            }
            $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
            if ($info.ProductName -ne 'QUANTICO' -or $info.CompanyName -ne ('Itera' + [char]0xE7 + [char]0xE3 + 'o') -or
                $info.FileDescription -ne 'Post-quantum cryptographic readiness assessment for Windows') {
                throw 'Portable executable product metadata does not match the approved identity.'
            }
            if ((Test-Path (Join-Path $location 'coreclr.dll')) -ne ($name -like '*self-contained')) { throw 'Package layout does not match the deployment mode.' }
        }
        if (!$built) { continue }
        $uiSkip=if(!$interactive){'An interactive Windows desktop is required.'}
        [void](Check "$name.DependencyUi" {
            $folder=Join-Path $location 'dependency-workspace'
            New-Item -ItemType Directory -Path $folder | Out-Null
            $fixture=Join-Path $PSScriptRoot 'AssessmentTests/bin/Release/net10.0/Quantico.AssessmentTests.exe'
            $scenarios=@(@{ Peer=(Join-Path $folder 'missing-openssl.exe'); Pattern='OpenSSL was enabled but no installation was detected' })
            if (Test-Path -LiteralPath $fixture) {
                $scenarios += @{ Peer=$fixture; Pattern='detected OpenSSL installation is incompatible' }
            }
            foreach($scenario in $scenarios) {
                $gui=Start-Gui $exe $folder $false $scenario.Peer
                try {
                    [void](Status $gui 'engine ready')
                    [void](Wait-Until {
                        $item=Find-Element (Get-Window $gui) 'DependencyStatus'
                        if($item.Current.Name -match $scenario.Pattern){$true}
                    } 'OpenSSL dependency classification')
                } finally { Close-Gui $gui }
            }
        } $uiSkip)
        $data=Join-Path $location 'workspace'
        $nativeSnapshot=$null
        [void](Check "$name.NativeUi" {
            $before=Snapshot-Resources
            $gui=Start-Gui $exe $data $true
            try {
                Invoke-Button (Wait-Until { Find-Modal $gui 'ConsentDecline' } 'workspace invitation')
                [void](Status $gui 'declined')
                if (Test-Path $data) { throw 'Declined workspace was created.' }
                Select-Nav $gui 'NavSettings'
                Invoke-At $gui 'ShowAbout'
                $licence = Wait-Until { Find-Element (Get-Window $gui) 'AboutLicense' } 'offline MIT licence'
                $licence.GetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern).Expand()
                $licenceText = Wait-Until { Find-Element (Get-Window $gui) 'AboutLicenseText' } 'embedded MIT licence text'
                if ($licenceText.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).Current.Value -notmatch 'THE SOFTWARE IS PROVIDED') {
                    throw 'Complete offline MIT terms are unavailable.'
                }
                Select-Nav $gui 'NavOverview'
                Select-Nav $gui 'NavSettings'
                Invoke-At $gui 'SettingsSetup'
                Invoke-Button (Wait-Until { Find-Modal $gui 'ConsentAllow' } 'workspace consent')
                [void](Status $gui 'engine ready')
                Select-Nav $gui 'NavAssessment'
                Invoke-At $gui 'QuickAssessment'
                [void](Status $gui '^Assessment completed$')
                if (Get-ChildItem $data -Recurse -Filter matrix.csv) { throw 'Quick assessment created a TLS matrix.' }
                $lock=[IO.File]::Open((Join-Path $data '.quantico-operation.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
                try {
                    Invoke-At $gui 'FullAssessment'
                    [void](Status $gui '^Assessment unavailable')
                    if ($CliApplication) {
                        & $CliApplication cleanup --data-dir $data | Out-Null
                        if($LASTEXITCODE -ne 3){throw 'CLI and desktop did not honor the same workspace lock.'}
                    }
                } finally { $lock.Dispose() }
                Invoke-At $gui 'FullAssessment'
                Select-Nav $gui 'NavOverview'
                Select-Nav $gui 'NavAssessment'
                [void](Status $gui '^Assessment completed' 180)
                $script:nativeSnapshot=Get-ChildItem (Join-Path $data 'local-evidence') -Recurse -Filter assessment.json |
                    Sort-Object LastWriteTime | Select-Object -Last 1
                $rows=Get-Content $nativeSnapshot.FullName -Raw | ConvertFrom-Json
                if (!$rows -or !($rows | Where-Object Test -eq 'Signature')) { throw 'No real native signature observations were recorded.' }
                if ($rows[0].RunMode -ne 'Full' -or $rows[0].ExecutionMode -ne 'Native only' -or $rows[0].RunCompletion -ne 'Finished') {
                    throw 'Saved native assessment context did not match the run.'
                }
                $peerRows = @($rows | Where-Object { $_.Test -eq 'OpenSSL' -or $_.TlsClient -eq 'OpenSSL' -or $_.Origin -eq 'OpenSSL' })
                if (!$peerRows -or ($peerRows | Where-Object Status -ne 'SKIPPED')) {
                    throw 'Native-only mode did not classify OpenSSL exclusions as skips.'
                }
                if ($CliApplication) {
                    $cliData = Join-Path $location 'cli-parity'
                    & $CliApplication assess --full --openssl (Join-Path $location 'missing-openssl.exe') --data-dir $cliData *> (Join-Path $location 'cli-parity.log')
                    if ($LASTEXITCODE -ne 3) { throw 'Native-only CLI assessment did not return its documented prerequisite status.' }
                    $cliFile = Get-ChildItem (Join-Path $cliData 'local-evidence') -Recurse -Filter assessment.json | Select-Object -First 1
                    $cliRows = Get-Content $cliFile.FullName -Raw | ConvertFrom-Json
                    $project = {
                        param($samples)
                        $samples | Where-Object Test -in 'Signature','KemRoundTrip','PrivateKey','SchannelCredential','TlsHandshake','CertificateImport' |
                            ForEach-Object { "$($_.Test)|$($_.Algorithm)|$($_.Origin)|$($_.Group)|$($_.CipherSuite)|$($_.Status)" } | Sort-Object
                    }
                    $desktopNative = $rows | Where-Object { $_.Origin -ne 'OpenSSL' -and $_.TlsClient -ne 'OpenSSL' }
                    $cliNative = $cliRows | Where-Object { $_.Origin -ne 'OpenSSL' -and $_.TlsClient -ne 'OpenSSL' }
                    if (Compare-Object @(& $project $desktopNative) @(& $project $cliNative)) { throw 'Native desktop and CLI probe classifications differ.' }
                }
                Select-Nav $gui 'NavAlgorithms'
                $search=Wait-Until { Find-Element (Get-Window $gui) 'AlgorithmSearch' } 'algorithm filters'
                $search.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('NO-MATCH-QNT-FIXTURE')
                Start-Sleep -Milliseconds 240
                $algo=Find-Element (Get-Window $gui) 'AlgorithmRows'
                if ($algo.FindAll([Windows.Automation.TreeScope]::Children,[Windows.Automation.Condition]::TrueCondition).Count -gt 1) {
                    throw 'Algorithm filter did not reduce the results.'
                }
                $search.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('')
                Select-Nav $gui 'NavTLSmatrix'
                $filter=Wait-Until { Find-Element (Get-Window $gui) 'EvidenceSearch' } 'TLS filter'
                $filter.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('NO-MATCH-QNT-FIXTURE')
                [void](Wait-Until { $e=Find-Element (Get-Window $gui) 'EvidenceCount'; if($e.Current.Name -match '^0 of '){$true} } 'filtered TLS count')
                Select-Nav $gui 'NavHistory'
                [void](Wait-Until { Find-Element (Get-Window $gui) 'HistoryRows' } 'history')
                Select-Nav $gui 'NavReports'
                [void](Wait-Until { Find-Element (Get-Window $gui) 'ExportReport' } 'report controls')
                if (!(Get-ChildItem $data -Recurse -Filter '*-public-report.html')) { throw 'Automatic sanitized report missing.' }
                if (!$OpenSsl -and $Screenshot -and !(Test-Path -LiteralPath $Screenshot)) {
                    Select-Nav $gui 'NavOverview'
                    Capture-Window $gui $Screenshot
                }
            } finally { Close-Gui $gui }
            if ((Snapshot-Resources) -cne $before -or (Get-ChildItem $data -Recurse -Filter '*.lease')) {
                throw 'Native acceptance changed the certificate/key inventories or retained leases.'
            }
        } $uiSkip)

        [void](Check "$name.Worker" {
            & $workerHelper -Application $exe -OpenSsl $OpenSsl -Workspace (Join-Path $location 'worker-test') -Checks Worker
            & (Join-Path $PSScriptRoot 'Test-DesktopWorkerLifecycle.ps1') -Application $exe -OpenSsl $OpenSsl
        } $(if(!$OpenSsl){'A compatible trusted OpenSSL installation was not supplied.'}))

        [void](Check "$name.LiveUi" {
            $testData=Join-Path $location 'live-workspace'
            New-Item -ItemType Directory -Path $testData | Out-Null
            $before=Snapshot-Resources
            $gui=Start-Gui $exe $testData $false
            try {
                [void](Status $gui 'engine ready')
                Select-Nav $gui 'NavAssessment'
                Invoke-At $gui 'FullAssessment'
                [void](Status $gui '^Assessment completed' 180)
                & $workerHelper -Application $exe -OpenSsl $OpenSsl -Workspace (Join-Path $location 'live-test') -DataDirectory $testData -Checks Tls
                if ($Screenshot -and !(Test-Path -LiteralPath $Screenshot)) {
                    Select-Nav $gui 'NavOverview'
                    Start-Sleep -Milliseconds 400
                    Capture-Window $gui $Screenshot
                    Select-Nav $gui 'NavAssessment'
                }
                Invoke-At $gui 'FullAssessment'
                [void](Wait-Until {
                    $context=Find-Element (Get-Window $gui) 'ProbeContext'
                    if($context -and $context.Current.Name -match 'completed,.*pending'){$true}
                } 'live assessment progress')
                Invoke-At $gui 'CancelAssessment'
                [void](Status $gui 'cancelled')
                $partial=Get-ChildItem (Join-Path $testData 'local-evidence') -Recurse -Filter assessment.json |
                    Sort-Object LastWriteTime | Select-Object -Last 1
                $findings=Get-Content $partial.FullName -Raw | ConvertFrom-Json
                if (!($findings | Where-Object { $_.Test -eq 'AssessmentMode' -and $_.Status -eq 'INCONCLUSIVE' })) {
                    throw 'Cancellation after probes begin did not preserve partial evidence.'
                }
            } finally { Close-Gui $gui }
            if ((Snapshot-Resources) -cne $before -or (Get-ChildItem $testData -Recurse -Filter '*.lease')) {
                throw 'Live acceptance changed the certificate/key inventories or retained leases.'
            }
        } $(if($uiSkip){$uiSkip} elseif(!$OpenSsl){'Live TLS and partial probe cancellation require compatible OpenSSL.'}))
    }
} finally {
    $failed=@($results | Where-Object status -eq 'FAIL').Count
    $result=[ordered]@{ commit=$commit; exitCode=[int][bool]$failed; tests=$results.ToArray() }
    $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $report 'desktop-acceptance.json') -Encoding UTF8
    if (!$failed -and !$Retain) {
        $resolved=(Resolve-Path -LiteralPath $workspace).Path
        if ([IO.Path]::GetDirectoryName($resolved) -cne $temp.TrimEnd('\') -or [IO.Path]::GetFileName($resolved) -cne $runId) {
            throw 'Unexpected desktop test workspace location.'
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    } else { Write-Host "Retained workspace: $workspace" }
    Write-Host "Desktop acceptance report: $report"
}
exit $result.exitCode
