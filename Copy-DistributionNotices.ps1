[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Bundle,
    [Parameter(Mandatory)][string]$Project,
    [Parameter(Mandatory)][string]$AssemblyName
)

$ErrorActionPreference = 'Stop'
foreach ($file in 'LICENSE','THIRD-PARTY-NOTICES.md') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $Bundle
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'docs/Portable.md') -Destination (Join-Path $Bundle 'QUICK-START.md')

$notices = Join-Path $Bundle 'third-party-notices'
New-Item -ItemType Directory -Path $notices -Force | Out-Null
$version = (dotnet --version).Trim()
if ($LASTEXITCODE) { throw 'Unable to identify the .NET SDK.' }
$sdk = dotnet --list-sdks | Where-Object { $_ -match ('^' + [regex]::Escape($version) + ' \[(.+)\]$') } | Select-Object -First 1
if ($LASTEXITCODE -or !$sdk -or $sdk -notmatch ' \[(.+)\]$') { throw 'Unable to locate .NET SDK notices.' }
$dotnetRoot = Split-Path $Matches[1] -Parent
Copy-Item -LiteralPath (Join-Path $dotnetRoot 'LICENSE.txt') -Destination (Join-Path $notices 'dotnet-host-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $dotnetRoot 'ThirdPartyNotices.txt') -Destination (Join-Path $notices 'dotnet-host-ThirdPartyNotices.txt')

$deps = Get-Content -LiteralPath (Join-Path $Bundle "$AssemblyName.deps.json") -Raw | ConvertFrom-Json
$runtime = @($deps.libraries.PSObject.Properties.Name | Where-Object { $_ -match '^runtimepack[.]Microsoft[.]NETCore[.]App[.]Runtime[.]win-x64/' })
if ($runtime.Count -gt 0) {
    if ($runtime.Count -ne 1) { throw 'Unexpected .NET runtime pack inventory.' }
    $runtimeVersion = ($runtime[0] -split '/')[1]
    $assets = Get-Content -LiteralPath (Join-Path (Split-Path $Project) 'obj/project.assets.json') -Raw | ConvertFrom-Json
    $package = $assets.packageFolders.PSObject.Properties.Name | ForEach-Object {
        Join-Path $_ "microsoft.netcore.app.runtime.win-x64/$runtimeVersion"
    } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (!$package) { throw 'The redistributable runtime pack notices could not be located.' }
    Copy-Item -LiteralPath (Join-Path $package 'LICENSE.TXT') -Destination (Join-Path $notices "dotnet-$runtimeVersion-LICENSE.txt")
    Copy-Item -LiteralPath (Join-Path $package 'THIRD-PARTY-NOTICES.TXT') -Destination (Join-Path $notices "dotnet-$runtimeVersion-THIRD-PARTY-NOTICES.txt")
}
