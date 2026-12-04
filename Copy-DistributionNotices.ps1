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
$deps = Get-Content -LiteralPath (Join-Path $Bundle "$AssemblyName.deps.json") -Raw | ConvertFrom-Json
$runtime = @($deps.libraries.PSObject.Properties.Name | Where-Object { $_ -match '^runtimepack[.]Microsoft[.]NETCore[.]App[.]Runtime[.]win-x64/' })
$selfContained = ($runtime.Count -gt 0).ToString().ToLowerInvariant()
$apphost = dotnet msbuild $Project -p:RuntimeIdentifier=win-x64 "-p:SelfContained=$selfContained" -t:ResolveFrameworkReferences -getProperty:AppHostSourcePath
if ($LASTEXITCODE -or @($apphost).Count -ne 1 -or
    $apphost -notmatch '(?i)[\\/]microsoft[.]netcore[.]app[.]host[.]win-x64[\\/](?<version>[0-9]+[.][0-9]+[.][0-9]+)[\\/]runtimes[\\/]win-x64[\\/]native[\\/]apphost[.]exe$') {
    throw 'Unable to identify the exact .NET apphost used for publish.'
}
$hostVersion = $Matches.version
$cache = Join-Path (Split-Path $Project) "obj/host-notices/$hostVersion"
$hostPack = Join-Path $cache 'pack'
$hostTemplate = Join-Path $hostPack 'runtimes/win-x64/native/apphost.exe'
if (!(Test-Path -LiteralPath $hostTemplate -PathType Leaf)) {
    New-Item -ItemType Directory -Path $cache -Force | Out-Null
    $zip = Join-Path $cache 'apphost.zip'
    $id = 'microsoft.netcore.app.host.win-x64'
    curl.exe --fail --silent --show-error --retry 2 --location "https://api.nuget.org/v3-flatcontainer/$id/$hostVersion/$id.$hostVersion.nupkg" -o $zip
    if ($LASTEXITCODE) { throw 'Unable to retrieve the exact Microsoft apphost package notices.' }
    Expand-Archive -LiteralPath $zip -DestinationPath $hostPack -Force
}
if ((Get-FileHash -LiteralPath $apphost).Hash -cne (Get-FileHash -LiteralPath $hostTemplate).Hash) {
    throw 'The redistributable apphost template does not match the official notice package.'
}
Copy-Item -LiteralPath (Join-Path $hostPack 'LICENSE.TXT') -Destination (Join-Path $notices 'dotnet-host-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $hostPack 'THIRD-PARTY-NOTICES.TXT') -Destination (Join-Path $notices 'dotnet-host-ThirdPartyNotices.txt')
"Microsoft.NETCore.App.Host.win-x64 $hostVersion" | Set-Content -Encoding ascii -LiteralPath (Join-Path $notices 'dotnet-host-version.txt')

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
