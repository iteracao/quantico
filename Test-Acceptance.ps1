[CmdletBinding()]
param(
    [string]$Mode = 'Quick',
    [string[]]$Test,
    [string[]]$Distribution = @('FrameworkDependent','SelfContained'),
    [string]$OpenSsl,
    [string]$Edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    [switch]$NativeOnly,
    [switch]$AuthorizeMachineKeys,
    [string]$Retain = 'OnFailure',
    [string]$ReportDirectory
)

$ErrorActionPreference = 'Stop'
if (!$ReportDirectory) { $ReportDirectory = Join-Path $PSScriptRoot 'local-evidence' }
$testNames = 'Regression','Package','Doctor','Setup','Quick','Full','Report','Export','Cleanup','Arguments','Dependencies','Cancellation','Worker','Tls','Browser'
if ($Mode -notin 'Quick','Full','Individual','Elevated' -or ($Test | Where-Object { $_ -notin $testNames }) -or
    !$Distribution -or ($Distribution | Where-Object { $_ -notin 'FrameworkDependent','SelfContained' }) -or
    $Retain -notin 'OnFailure','Always','Never' -or ($Mode -eq 'Individual') -ne [bool]$Test -or
    ($Mode -eq 'Elevated') -ne [bool]$AuthorizeMachineKeys -or ($NativeOnly -and $OpenSsl)) {
    Write-Error 'Invalid acceptance selection. Use -Test in Individual mode and -AuthorizeMachineKeys in Elevated mode.' -ErrorAction Continue
    exit 2
}
if ($env:OS -ne 'Windows_NT' -or !$env:PROCESSOR_ARCHITECTURE -or !$([Environment]::Is64BitOperatingSystem) -or
    !(Get-Command dotnet.exe -ErrorAction SilentlyContinue) -or !(Get-Command git.exe -ErrorAction SilentlyContinue) -or
    !(dotnet.exe --list-sdks | Where-Object { $_ -match '^10\.' })) {
    Write-Error 'Acceptance requires Windows x64, Git and the .NET 10 SDK.' -ErrorAction Continue
    exit 3
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try { $elevated = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
finally { $identity.Dispose() }
if ($Mode -eq 'Elevated' -and !$elevated) {
    Write-Error 'Run Elevated mode in an elevated PowerShell session with explicit machine-key consent.' -ErrorAction Continue
    exit 3
}

$selected = switch ($Mode) {
    'Quick' { 'Regression','Package','Doctor','Setup','Quick','Report','Export','Cleanup','Arguments','Dependencies' }
    'Full' { 'Regression','Package','Doctor','Setup','Quick','Full','Report','Export','Cleanup','Arguments','Dependencies','Cancellation','Worker','Tls','Browser' }
    'Individual' { $Test }
    'Elevated' { 'MachineKeys' }
}
$commit = git -C $PSScriptRoot rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[a-f0-9]{40}$') { exit 3 }
$dirty = [bool](git -C $PSScriptRoot status --porcelain)
$version = ([xml](Get-Content (Join-Path $PSScriptRoot 'QuantumDiagnostics.csproj') -Raw)).Project.PropertyGroup.Version
$id = 'quantico-acceptance-' + [guid]::NewGuid().ToString('N')
$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$workspace = Join-Path $temp $id
$report = Join-Path $ReportDirectory $id
$tests = Join-Path $PSScriptRoot 'tests'
$shell = (Get-Process -Id $PID).Path
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
New-Item -ItemType Directory -Path $workspace,$report -Force | Out-Null
$rows = [Collections.Generic.List[object]]::new()
$startedUtc = [DateTime]::UtcNow
$clock = [Diagnostics.Stopwatch]::StartNew()

function Check([string]$Id, [string]$Expected, [scriptblock]$Action, [string]$Skip = '') {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $status = 'PASS'
    if ($Skip) { $status = 'SKIP'; $observed = $Skip }
    else {
        try { $observed = (& $Action) -join ' ' }
        catch {
            $status = 'FAIL'
            $_ | Out-String | Add-Content -LiteralPath (Join-Path $workspace 'failures.log')
            $observed = 'Assertion failed. See the retained local workspace if available.'
        }
    }
    $rows.Add([pscustomobject]@{ id=$Id; status=$status; durationMs=$timer.ElapsedMilliseconds; expected=$Expected; observed=$observed })
    Write-Host "[$status] $Id $observed"
    return ($status -eq 'PASS')
}

function Invoke-App([string[]]$Arguments, [int[]]$Expected, [string]$Label, [switch]$Monitor) {
    $out = Join-Path $work "$Label.stdout.log"
    $err = Join-Path $work "$Label.stderr.log"
    $quoted = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $p = Start-Process -FilePath $app -ArgumentList $quoted -WorkingDirectory (Split-Path $app) -WindowStyle Hidden `
        -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
    $handle = $p.Handle
    $seen = [Collections.Generic.HashSet[int]]::new()
    [void]$seen.Add($p.Id)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        while (!$p.HasExited) {
            if ($timer.Elapsed.TotalSeconds -gt 480) { throw 'Packaged command timed out.' }
            if ($Monitor) {
                foreach ($entry in @(Get-CimInstance Win32_Process -Filter "Name='Quantico.exe' or Name='openssl.exe' or Name='powershell.exe'")) {
                    if ($seen.Contains([int]$entry.ParentProcessId)) { [void]$seen.Add([int]$entry.ProcessId) }
                }
                foreach ($line in (netstat.exe -ano -p tcp)) {
                    if ($line -match '^\s*TCP\s+(\S+)\s+\S+\s+LISTENING\s+(\d+)' -and $seen.Contains([int]$Matches[2])) {
                        $endpoint = $Matches[1]
                        if ($endpoint -notmatch '^127\.0\.0\.1:') { throw 'The assessment opened a non-loopback listener.' }
                        [void]$listened.Add([int]($endpoint -split ':')[-1])
                    }
                }
            }
            if (!$p.HasExited) { Start-Sleep -Milliseconds 100 }
        }
        $p.WaitForExit()
        $code = $p.ExitCode
        if ($code -notin $Expected) {
            throw "Unexpected exit $code for $Label (expected $Expected)."
        }
        return [pscustomobject]@{ Exit=$code; Text=(Get-Content -LiteralPath $out -Raw); Error=(Get-Content -LiteralPath $err -Raw) }
    } finally {
        foreach ($childId in $seen) { [void]$processIds.Add($childId) }
        if (!$p.HasExited) { & taskkill.exe /PID $p.Id /T /F | Out-Null; $p.WaitForExit(3000) | Out-Null }
        $p.Dispose()
    }
}

function Read-Findings([string]$Directory) {
    $json = Get-ChildItem -LiteralPath $Directory -Filter assessment.json -Recurse | Select-Object -First 1
    if (!$json -or !(Test-Path (Join-Path $json.DirectoryName 'assessment.html')) -or
        !(Get-ChildItem -LiteralPath $Directory -Recurse -Filter '*-public-report.html')) { throw 'Assessment reports are missing.' }
    Get-Content -LiteralPath $json.FullName -Raw | ConvertFrom-Json | ForEach-Object { $_ }
}

function Get-Resources {
    $scopes = @('user')
    if ($Mode -eq 'Elevated') { $scopes += 'machine' }
    $keys = foreach ($scope in $scopes) {
        [string[]]$scopeArgs = if ($scope -eq 'user') { @('-user') } else { @() }
        $result = & certutil.exe @scopeArgs -csp 'Microsoft Software Key Storage Provider' -key 2>&1
        if ($LASTEXITCODE -ne 0) { throw 'Unable to inventory CNG laboratory keys.' }
        [regex]::Matches(($result -join ' '), 'QUANTICO-lab-[0-9a-fA-F]{32}') | ForEach-Object { "$scope/$($_.Value)" }
    }
    $certs = foreach ($location in 'CurrentUser','LocalMachine') {
        foreach ($name in 'My','Root') {
            $store = [Security.Cryptography.X509Certificates.X509Store]::new($name, $location)
            try {
                $flags = [Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly'
                $store.Open($flags)
                $store.Certificates | ForEach-Object { "$location/$name/$($_.Thumbprint)" }
            } finally { $store.Dispose() }
        }
    }
    return (@($keys) + @($certs) | Sort-Object -Unique) -join ','
}

function Assert-Cleanup {
    if ((Get-Resources) -cne $before) { throw 'The certificate or laboratory-key inventory changed.' }
    if (Get-ChildItem -LiteralPath $work -Filter '*.lease' -Recurse) { throw 'A laboratory lease remained.' }
    foreach ($process in (Get-CimInstance Win32_Process -Filter "Name='Quantico.exe' or Name='openssl.exe' or Name='msedge.exe' or Name='Quantico.AssessmentTests.exe'")) {
        if ($processIds.Contains([int]$process.ProcessId) -or
            ($process.CommandLine -and $process.CommandLine.IndexOf($work,[StringComparison]::OrdinalIgnoreCase) -ge 0)) {
            throw 'An observed child process remained.'
        }
    }
    foreach ($line in (netstat.exe -ano -p tcp)) {
        if ($line -match '^\s*TCP\s+127\.0\.0\.1:(\d+)\s+\S+\s+LISTENING\s+\d+' -and $listened.Contains([int]$Matches[1])) {
            throw 'An observed loopback listener remained.'
        }
    }
    "Inventories unchanged, zero leases or surviving observed processes; $($listened.Count) loopback ports observed."
}

Push-Location $PSScriptRoot
try {
    $fixtureReady = $false
    if ('Regression' -in $selected -or 'Dependencies' -in $selected -or 'Cancellation' -in $selected) {
        $fixtureReady = Check 'QNT-026.Fixture' 'Build the existing regression executable with warnings as errors.' {
            & dotnet.exe build tests/AssessmentTests -c Release -warnaserror *> (Join-Path $workspace 'build.log')
            if ($LASTEXITCODE) { throw 'Build failed.' }
            'Release build succeeded.'
        }
    }
    $fixture = Join-Path $tests 'AssessmentTests\bin\Release\net10.0\Quantico.AssessmentTests.exe'
    if ('Regression' -in $selected) {
        foreach ($regression in 'Assessment','Privacy','Publication','Publication-Fixtures') {
            [void](Check "QNT-026.Regression.$regression" 'Existing regression exits 0.' {
                $log = Join-Path $workspace "$regression.log"
                $ErrorActionPreference = 'Continue'
                if ($regression -eq 'Assessment') { & $fixture *> $log }
                else { & $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $tests "Test-$regression.ps1") *> $log }
                if ($LASTEXITCODE) { throw 'Regression failed.' }
                'Existing check passed.'
            } -Skip $(if (!$fixtureReady -and $regression -in 'Assessment','Privacy') { 'Release build failed.' }))
        }
    }

    $missing = Join-Path $workspace 'missing-openssl.exe'
    $candidate = $OpenSsl
    if (!$candidate -and !$NativeOnly) {
        $candidate = (Get-Command openssl.exe -ErrorAction SilentlyContinue | Select-Object -First 1).Source
        if (!$candidate) { $candidate = Join-Path $env:ProgramFiles 'FireDaemon OpenSSL 3\bin\openssl.exe' }
    }
    $peer = $missing
    $compatible = $false
    if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        $candidate = (Resolve-Path -LiteralPath $candidate).Path
        $text = & $candidate version 2>$null
        if ($LASTEXITCODE -eq 0 -and $text -match '^OpenSSL (\d+\.\d+\.\d+)') {
            $compatible = [version]$Matches[1] -ge [version]'3.5'
            if ($compatible) { $peer = $candidate }
        }
    }
    $workerAvailable = $compatible -and @('-3-x64.dll','-3.dll').Where({
        $directory = Split-Path $peer
        (Test-Path (Join-Path $directory "libcrypto$_")) -and (Test-Path (Join-Path $directory "libssl$_"))
    }).Count -gt 0

    $packages = if ($selected | Where-Object { $_ -ne 'Regression' }) { $Distribution | Select-Object -Unique }
    foreach ($flavor in $packages) {
        $work = Join-Path $workspace $flavor
        New-Item -ItemType Directory -Path $work | Out-Null
        $prefix = "QNT-026.$flavor"
        $processIds = [Collections.Generic.HashSet[int]]::new()
        $listened = [Collections.Generic.HashSet[int]]::new()
        $appDir = Join-Path $work 'app'
        $app = Join-Path $appDir 'Quantico.exe'
        $quickData = Join-Path $work 'quick'
        $fullData = Join-Path $work 'full'
        $bundle = if ($flavor -eq 'SelfContained') { 'self-contained' } else { 'framework-dependent' }
        $archive = Join-Path $work "quantico-win-x64-$bundle.zip"
        $built = Check "$prefix.Package" 'Release ZIP, SHA-256, application version and full Git revision agree.' {
            & $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Build-Distribution.ps1') `
                -OutputDirectory $work $(if ($flavor -eq 'SelfContained') { '-SelfContained' }) *> (Join-Path $work 'package.log')
            if ($LASTEXITCODE -ne 0) { throw 'Distribution build failed.' }
            $checksum = (Get-Content -LiteralPath "$archive.sha256" -Raw).Trim()
            if ($checksum -notmatch '^[0-9A-Fa-f]{64}$' -or (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $checksum) {
                throw 'Package checksum mismatch.'
            }
            Expand-Archive -LiteralPath $archive -DestinationPath $appDir
            if ((Test-Path (Join-Path $appDir 'coreclr.dll')) -ne ($flavor -eq 'SelfContained')) {
                throw 'The archive contents do not match the requested deployment mode.'
            }
            foreach ($notice in 'LICENSE','QUICK-START.md','THIRD-PARTY-NOTICES.md',
                'third-party-notices/dotnet-host-LICENSE.txt','third-party-notices/dotnet-host-ThirdPartyNotices.txt') {
                if (!(Test-Path -LiteralPath (Join-Path $appDir $notice) -PathType Leaf)) { throw "Package notice missing: $notice" }
            }
            if ($flavor -eq 'SelfContained' -and !(Get-ChildItem (Join-Path $appDir 'third-party-notices') -Filter 'dotnet-10.*-THIRD-PARTY-NOTICES.txt')) {
                throw 'Self-contained runtime notices are missing.'
            }
            $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($app)
            if ($info.ProductName -ne 'QUANTICO' -or $info.CompanyName -ne ('Itera' + [char]0xE7 + [char]0xE3 + 'o') -or
                $info.FileDescription -ne 'Post-quantum cryptographic readiness assessment for Windows') {
                throw 'Portable CLI executable product metadata does not match the approved identity.'
            }
            $licence = Invoke-App @('--license') @(0) 'license'
            if ($licence.Text -notmatch 'THE SOFTWARE IS PROVIDED' -or $licence.Text -notmatch 'MIT License') {
                throw 'Complete offline MIT terms are unavailable.'
            }
            $appVersion = Invoke-App @('--version','--full') @(0) 'version'
            if ($appVersion.Text.Trim() -cne "QUANTICO $version | build $commit") { throw 'Package version or full revision mismatch.' }
            "Verified version $version and SHA-256 $checksum."
        }
        if (!$built) {
            foreach ($name in $selected | Where-Object { $_ -notin 'Package','Regression' }) {
                [void](Check "QNT-026.$flavor.$name" 'Packaged command runs.' {} 'Distribution verification failed.')
            }
            continue
        }
        $inventory = Check "QNT-028.$flavor.Baseline" 'Snapshot certificate stores and QUANTICO CNG key names.' {
            $script:before = Get-Resources
            'Read-only baseline captured.'
        }
        $needQuick = [bool](@($selected | Where-Object { $_ -in 'Quick','Report','Export' }).Count)
        $needFull = [bool](@($selected | Where-Object { $_ -in 'Full','Tls','Browser','MachineKeys' }).Count)
        $quickOk = $false
        $fullOk = $false
        if ('Doctor' -in $selected) {
            [void](Check "QNT-026.$flavor.Doctor" 'Doctor reports the scoped OpenSSL prerequisite.' {
                $expect = if ($compatible) { @(0) } else { @(3) }
                $result = Invoke-App @('doctor','--openssl',$peer,'--data-dir',$work) $expect 'doctor'
                if ($result.Text -notmatch '\[PASS\] System:' -or $result.Text -notmatch 'OpenSSL:') { throw 'Doctor omitted inventory.' }
                "CLI exit $($result.Exit)."
            })
        }
        if ('Setup' -in $selected) {
            [void](Check "QNT-026.$flavor.Setup" 'Refusal exits 2 and creates no directory; explicit consent exits 0 and creates it.' {
                $setup = Join-Path $work 'setup'
                # An explicit stdin file makes the refusal test unattended even in a desktop session.
                $stdin = Join-Path $work 'setup.stdin'
                [IO.File]::WriteAllText($stdin, "n`r`n")
                $refused = Start-Process $app -ArgumentList ('setup --openssl "'+$peer+'" --data-dir "'+$setup+'"') `
                    -WorkingDirectory $appDir -WindowStyle Hidden -RedirectStandardInput $stdin -PassThru `
                    -RedirectStandardOutput (Join-Path $work 'refusal.stdout.log') `
                    -RedirectStandardError (Join-Path $work 'refusal.stderr.log')
                $handle = $refused.Handle
                try {
                    if (!$refused.WaitForExit(45000) -or $refused.ExitCode -ne 2 -or (Test-Path $setup)) { throw 'Setup refusal failed.' }
                } finally {
                    if (!$refused.HasExited) { & taskkill.exe /PID $refused.Id /T /F | Out-Null }
                    $refused.Dispose()
                }
                $null = Invoke-App @('setup','--yes','--openssl',$peer,'--data-dir',$setup) @(0) 'setup'
                if (!(Test-Path $setup -PathType Container)) { throw 'Authorized setup omitted workspace.' }
                'Refusal exited 2; consent exited 0.'
            })
        }
        if ($needQuick) {
            $quickOk = Check "QNT-026.$flavor.Quick" 'Quick produces local and public reports without a TLS CSV.' {
                $result = Invoke-App @('assess','--quick','--openssl',$peer,'--data-dir',$quickData) @(0,1) 'quick'
                $null = Read-Findings $quickData
                if (Get-ChildItem $quickData -Recurse -Filter 'matrix.csv') { throw 'Quick emitted a TLS CSV.' }
                "CLI exit $($result.Exit); reports verified."
            }
        }
        if ('Dependencies' -in $selected) {
            foreach ($scenario in 'Missing','Outdated','Compatible') {
                $skip = switch ($scenario) {
                    'Outdated' { if (!$fixtureReady) { 'Version fixture could not be built.' } }
                    'Compatible' { if (!$compatible) { 'No compatible OpenSSL peer selected.' } }
                }
                [void](Check "QNT-027.$flavor.$scenario" 'Doctor classifies the explicit OpenSSL candidate without modifying the installation.' {
                    $path = switch ($scenario) { 'Missing' { $missing } 'Outdated' { $fixture } 'Compatible' { $peer } }
                    $expected = switch ($scenario) { 'Missing' { 'PREREQUISITE_MISSING' } 'Outdated' { 'INCOMPATIBLE' } 'Compatible' { 'PASS' } }
                    $result = Invoke-App @('doctor','--openssl',$path,'--data-dir',$work) $(if ($scenario -eq 'Compatible') { @(0) } else { @(3) }) $scenario
                    if ($result.Text -notmatch "\[$expected\] OpenSSL:") { throw 'Incorrect dependency classification.' }
                    "$expected; CLI exit $($result.Exit)."
                } -Skip $skip)
            }
        }
        if ($needFull) {
            $operation = if ($Mode -eq 'Elevated') { 'MachineKeys' } else { 'Full' }
            $fullOk = Check "QNT-028.$flavor.$operation" 'Full assessment completes and saves evidence with scoped diagnostic results.' {
                $options = @('assess','--full','--openssl',$peer,'--data-dir',$fullData)
                if ($Mode -eq 'Elevated') { $options += '--machine-keys','--yes' }
                $result = Invoke-App $options $(if ($compatible) { @(0,1) } else { @(3) }) 'full' -Monitor
                $findings = @(Read-Findings $fullData)
                if (!($findings | Where-Object Test -eq 'Signature')) { throw 'Full assessment omitted native signature tests.' }
                if ($findings | Where-Object { $_.Test -eq 'Cleanup' -and $_.Status -eq 'FAIL' }) { throw 'Assessment reported failed cleanup.' }
                if ($Mode -eq 'Elevated' -and !($findings | Where-Object {
                    $_.Test -eq 'KeyGeneration' -and $_.Status -eq 'PASS' -and $_.Detail -match 'temporary CNG key'
                })) { throw 'No temporary machine key was exercised.' }
                "CLI exit $($result.Exit); $($findings.Count) observations. Capability verdicts remain diagnostic."
            } -Skip $(if (!$inventory) { 'Resource baseline unavailable.' })
        }
        $localData = if ($fullOk) { $fullData } else { $quickData }
        if ('Report' -in $selected) {
            [void](Check "QNT-026.$flavor.Report" 'Report returns the saved assessment summary.' {
                $result = Invoke-App @('report','--data-dir',$localData) @(0) 'report'
                if ($result.Text -notmatch 'Assessment summary') { throw 'Report omitted summary.' }
                'Summary returned.'
            } -Skip $(if (!$fullOk -and !$quickOk) { 'No assessment available.' }))
        }
        if ('Export' -in $selected) {
            [void](Check "QNT-026.$flavor.Export" 'Exports sanitized JSON while preserving the original evidence.' {
                $source = Get-ChildItem -LiteralPath $localData -Recurse -Filter assessment.json | Select-Object -First 1
                $hash = (Get-FileHash $source.FullName).Hash
                $destination = Join-Path $work 'explicit-export.json'
                $null = Invoke-App @('export','--data-dir',$localData,'--output',$destination) @(0) 'export'
                $projected = @(Get-Content $destination -Raw | ConvertFrom-Json | ForEach-Object { $_ })
                if (!(($projected | Select-Object -First 1).ReportId) -or
                    ($projected | Where-Object { $_.Detail -or $_.AssessmentId -or $_.StartedUtc }) -or
                    (Get-FileHash $source.FullName).Hash -ne $hash) { throw 'Invalid projection or source evidence changed.' }
                'Sanitized JSON verified; evidence digest unchanged.'
            } -Skip $(if (!$fullOk -and !$quickOk) { 'No assessment available.' }))
        }
        if ('Arguments' -in $selected) {
            [void](Check "QNT-026.$flavor.Arguments" 'Mutually exclusive modes and unconsented machine keys exit 2.' {
                $null = Invoke-App @('assess','--quick','--full') @(2) 'invalid-modes'
                $null = Invoke-App @('assess','--full','--machine-keys') @(2) 'invalid-machine-consent'
                'Both invalid calls exited 2.'
            })
        }
        if ('Cancellation' -in $selected) {
            foreach ($phase in 'Prerequisite','Probes') {
                $skip = if ($phase -eq 'Probes') {
                    if (!$compatible -or !$inventory) { 'Compatible OpenSSL or a resource baseline is unavailable.' }
                } elseif (!$fixtureReady) { 'Cancellation fixture unavailable.' }
                [void](Check "QNT-028.$flavor.Cancellation.$phase" "Ctrl+C during $phase returns CLI exit 130." {
                    $directory = Join-Path $work "cancel-$phase"
                    New-Item -ItemType Directory -Path $directory | Out-Null
                    $cancelPeer = if ($phase -eq 'Probes') { $peer } else { $fixture }
                    $argsText = '-NoProfile -ExecutionPolicy Bypass -File "'+(Join-Path $tests 'Test-AcceptanceProcess.ps1')+
                        '" -Application "'+$app+'" -Workspace "'+$directory+'" -Fixture "'+$cancelPeer+'"'
                    if ($phase -eq 'Probes') { $argsText += ' -DuringProbes' }
                    $runner = Start-Process $shell -ArgumentList $argsText -WindowStyle Hidden -PassThru `
                        -RedirectStandardOutput (Join-Path $directory 'helper.stdout.log') `
                        -RedirectStandardError (Join-Path $directory 'helper.stderr.log')
                    $handle = $runner.Handle
                    try {
                        if (!$runner.WaitForExit(35000) -or $runner.ExitCode -ne 0) {
                            throw "Packaged Ctrl+C helper failed with exit $($runner.ExitCode)."
                        }
                    } finally {
                        foreach ($marker in 'cancel-process','cancel-ready') {
                            $file = Join-Path $directory $marker
                            if (Test-Path -LiteralPath $file) {
                                $childId = (Get-Content -LiteralPath $file -Raw).Trim()
                                if ($childId -match '^\d+$') { [void]$processIds.Add([int]$childId) }
                            }
                        }
                        if (!$runner.HasExited) { & taskkill.exe /PID $runner.Id /T /F | Out-Null }
                        $runner.Dispose()
                    }
                    if ($phase -eq 'Probes') {
                        $partial = @(Read-Findings (Join-Path $directory 'cancel-data'))
                        if (!($partial | Where-Object { $_.Test -eq 'AssessmentMode' -and $_.Status -eq 'INCONCLUSIVE' })) {
                            throw 'Cancellation did not leave a scoped partial assessment.'
                        }
                    }
                    'CLI exited 130 in an isolated console.'
                } -Skip $skip)
            }
        }
        foreach ($checkName in @('Worker','Tls','Browser').Where({ $_ -in $selected })) {
            $skip = switch ($checkName) {
                'Worker' { if (!$workerAvailable) { 'Compatible OpenSSL with adjacent DLLs unavailable.' } }
                'Tls' { if (!$fullOk -or !$compatible) { 'Full TLS observations or compatible OpenSSL unavailable.' } }
                'Browser' { if (!$fullOk -or !(Test-Path -LiteralPath $Edge)) { 'Full reports or Edge unavailable.' } }
            }
            [void](Check "QNT-029.$flavor.$checkName" "Existing packaged $checkName checks pass." {
                $opts = @{ Application=$app; Workspace=(Join-Path $work "check-$checkName"); Checks=$checkName; DataDirectory=$fullData; Edge=$Edge }
                if ($compatible) { $opts.OpenSsl=$peer }
                & (Join-Path $tests 'Test-PackagedAcceptance.ps1') @opts
                'Existing packaged check passed.'
            } -Skip $skip)
        }
        if ('Cleanup' -in $selected -or $needFull) {
            [void](Check "QNT-028.$flavor.Cleanup" 'Cleanup is idempotent and preserves the assessment.' {
                $destination = if ($needFull) { $fullData } else { $quickData }
                $file = Get-ChildItem -LiteralPath $destination -Recurse -Filter 'assessment.json' -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($file) { $hash = (Get-FileHash $file.FullName).Hash }
                foreach ($attempt in 1,2) { $null = Invoke-App @('cleanup','--data-dir',$destination) @(0) "cleanup-$attempt" }
                if ($file -and (Get-FileHash $file.FullName).Hash -ne $hash) { throw 'Cleanup changed saved evidence.' }
                'Both invocations exited 0; existing evidence preserved.'
            })
        }
        [void](Check "QNT-028.$flavor.Resources" 'No surviving processes, listeners, leases, certificate or lab-key changes.' {
            Assert-Cleanup
        } -Skip $(if (!$inventory) { 'Resource baseline unavailable.' }))
    }
} catch {
    $_ | Out-String | Add-Content -LiteralPath (Join-Path $workspace 'failures.log')
    $rows.Add([pscustomobject]@{ id='QNT-026.Harness'; status='FAIL'; durationMs=$clock.ElapsedMilliseconds; expected='Acceptance orchestration completes.'; observed='The acceptance harness stopped unexpectedly.' })
} finally {
    Pop-Location
    $failed = @($rows | Where-Object status -eq 'FAIL').Count
    $unsafe = @($rows | Where-Object { $_.id -match '\.(?:Resources|Baseline)$' -and $_.status -ne 'PASS' }).Count
    $keep = $Retain -eq 'Always' -or ($Retain -eq 'OnFailure' -and $failed) -or $unsafe
    if (!$keep) {
        $resolved = (Resolve-Path -LiteralPath $workspace).Path
        if ([IO.Path]::GetDirectoryName($resolved) -cne $temp.TrimEnd('\') -or [IO.Path]::GetFileName($resolved) -cne $id) {
            throw 'Refusing to remove an unexpected workspace.'
        }
        try { Remove-Item -LiteralPath $resolved -Recurse -Force }
        catch {
            $keep = $true
            $failed++
            $rows.Add([pscustomobject]@{ id='QNT-028.Workspace'; status='FAIL'; durationMs=0; expected='Remove owned workspace.'; observed='Workspace removal failed.' })
        }
    }
    $result = [ordered]@{
        schema=1; id=$id; mode=$Mode; commit=$commit; version=$version; sourceDirty=$dirty
        startedUtc=$startedUtc.ToString('o'); durationMs=$clock.ElapsedMilliseconds; workspaceRetained=[bool]$keep
        exitCode=[int][bool]$failed; tests=@($rows.ToArray())
    }
    $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $report 'acceptance.json') -Encoding UTF8
    function Encode-Html($value) { [Net.WebUtility]::HtmlEncode([string]$value) }
    $table = ($rows | ForEach-Object {
        '<tr><td>'+(Encode-Html $_.id)+'</td><td>'+(Encode-Html $_.status)+'</td><td>'+(Encode-Html $_.durationMs)+'</td><td>'+(Encode-Html $_.expected)+'</td><td>'+(Encode-Html $_.observed)+'</td></tr>'
    }) -join "`n"
    @"
<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>QUANTICO acceptance</title><style>body{font:16px system-ui;margin:2rem;color:#17233a;background:#f3f6fa}table{border-collapse:collapse;width:100%;background:white}th,td{text-align:left;padding:.6rem;border-bottom:1px solid #dfe5ec}th{background:#17233a;color:white}</style>
<h1>QUANTICO acceptance</h1><p>$(Encode-Html $Mode) &middot; $(Encode-Html $version) &middot; $(Encode-Html $commit)</p>
<p>Started $(Encode-Html $result.startedUtc) &middot; $($result.durationMs) ms &middot; Exit $($result.exitCode) &middot; Dirty source: $dirty &middot; Workspace retained: $keep</p>
<table><thead><tr><th>Test</th><th>Status</th><th>ms</th><th>Expected</th><th>Observed</th></tr></thead><tbody>$table</tbody></table></html>
"@ | Set-Content -LiteralPath (Join-Path $report 'acceptance.html') -Encoding UTF8
    Write-Host "Acceptance reports: $report"
    if ($keep) { Write-Host "Retained acceptance workspace: $workspace" }
}
exit $result.exitCode
