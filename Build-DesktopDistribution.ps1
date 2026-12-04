[CmdletBinding()]
param([string]$OutputDirectory, [switch]$SelfContained)

$ErrorActionPreference = 'Stop'
if (!$OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot 'dist' }
$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$mode = if ($SelfContained) { 'self-contained' } else { 'framework-dependent' }
$bundle = Join-Path $root "quantico-desktop-win-x64-$mode"
$archive = $bundle + '.zip'
if ((Test-Path -LiteralPath $bundle) -or (Test-Path -LiteralPath $archive)) {
    throw 'The desktop distribution already exists. Use a fresh output directory.'
}
$project = Join-Path $PSScriptRoot 'src/Quantico.Desktop/Quantico.Desktop.csproj'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
dotnet publish $project -c Release -r win-x64 --self-contained $SelfContained.IsPresent.ToString().ToLowerInvariant() -warnaserror -p:DebugType=none -o $bundle
if ($LASTEXITCODE) { throw 'Desktop publish failed.' }

# Native NuGet dependencies can include PDBs even when managed symbols are disabled.
Get-ChildItem -LiteralPath $bundle -File -Filter '*.pdb' -Recurse | ForEach-Object {
    Remove-Item -LiteralPath $_.FullName
}

& (Join-Path $PSScriptRoot 'Copy-DistributionNotices.ps1') -Bundle $bundle -Project $project -AssemblyName Quantico.Desktop
$noticeFolder = Join-Path $bundle 'third-party-notices'
foreach ($document in 'Desktop-Licenses.md','Avalonia-NOTICE.md','Native-Licenses.md','Preview-Redistribution.md') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "docs/$document") -Destination $noticeFolder
}
$assets = Get-Content -LiteralPath (Join-Path (Split-Path $project) 'obj/project.assets.json') -Raw | ConvertFrom-Json
$packages = $assets.packageFolders.PSObject.Properties.Name
$index = foreach ($library in $assets.libraries.PSObject.Properties | Where-Object { $_.Value.type -eq 'package' }) {
    $location = $packages | ForEach-Object { Join-Path $_ $library.Value.path } |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (!$location) { throw 'Missing restored dependency metadata.' }
    $nuspec = Get-ChildItem -LiteralPath $location -Filter '*.nuspec' | Select-Object -First 1
    $metadata = ([xml](Get-Content $nuspec.FullName -Raw)).package.metadata
    $license = if ($metadata.license -is [string]) { $metadata.license } else { $metadata.license.InnerText }
    $licenseFiles = @($library.Value.files | Where-Object {
        [IO.Path]::GetFileName($_) -match '(?i)^(?:licen[cs]e|notice|third[-_. ]?party[-_. ]?notices?)(?:[._-].*)?$'
    })
    foreach ($relative in $licenseFiles) {
        $name = ($library.Name -replace '/', '-') + '-' + ($relative -replace '[\\/]', '-')
        Copy-Item -LiteralPath (Join-Path $location $relative) -Destination (Join-Path $noticeFolder $name)
    }
    "$($library.Name) | $license | $($metadata.licenseUrl) | $($metadata.projectUrl)"
}
@('QUANTICO Desktop dependency notices', 'Name / version | Package license | License URL | Project URL') + $index |
    Set-Content -LiteralPath (Join-Path $noticeFolder 'INDEX.txt') -Encoding UTF8
Compress-Archive -Path (Join-Path $bundle '*') -DestinationPath $archive
(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash |
    Set-Content -Encoding ascii -LiteralPath ($archive + '.sha256')
Write-Host "Local desktop distribution: $archive"
