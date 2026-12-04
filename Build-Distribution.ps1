[CmdletBinding()]
param([switch]$SelfContained, [string]$OutputDirectory = (Join-Path $PSScriptRoot 'dist'))

$ErrorActionPreference = 'Stop'
$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$flavor = if ($SelfContained) { 'win-x64-self-contained' } else { 'win-x64-framework-dependent' }
$bundle = Join-Path $root ('quantico-' + $flavor)
$archive = $bundle + '.zip'
if ((Test-Path -LiteralPath $bundle) -or (Test-Path -LiteralPath $archive)) {
    throw 'The distribution already exists. Move it before building again.'
}

$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$contained = $SelfContained.IsPresent.ToString().ToLowerInvariant()
dotnet publish (Join-Path $PSScriptRoot 'QuantumDiagnostics.csproj') -c Release -r win-x64 --self-contained $contained -warnaserror -p:DebugType=none -o $bundle
if ($LASTEXITCODE -ne 0) { throw 'Distribution build failed.' }

Move-Item -LiteralPath (Join-Path $bundle 'QuantumDiagnostics.exe') -Destination (Join-Path $bundle 'Quantico.exe')
& (Join-Path $PSScriptRoot 'Copy-DistributionNotices.ps1') -Bundle $bundle -Project (Join-Path $PSScriptRoot 'QuantumDiagnostics.csproj') -AssemblyName QuantumDiagnostics
$app = Join-Path $bundle 'Quantico.exe'
$info = [Diagnostics.FileVersionInfo]::GetVersionInfo($app)
if ($info.ProductName -ne 'QUANTICO' -or $info.CompanyName -ne ('Itera' + [char]0xE7 + [char]0xE3 + 'o') -or
    $info.FileDescription -ne 'Post-quantum cryptographic readiness assessment for Windows') {
    throw 'Portable CLI executable product metadata does not match the approved identity.'
}
$licence = & $app --license
if ($LASTEXITCODE -ne 0 -or ($licence -join "`n") -notmatch 'THE SOFTWARE IS PROVIDED') {
    throw 'The packaged app failed its offline licence smoke test.'
}
& $app --help
if ($LASTEXITCODE -ne 0) { throw 'The published app failed its help smoke test.' }
Compress-Archive -Path (Join-Path $bundle '*') -DestinationPath $archive
(Get-FileHash -LiteralPath $archive).Hash | Set-Content -Encoding ascii -LiteralPath ($archive + '.sha256')
Write-Host "Local distribution: $archive"
