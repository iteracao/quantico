$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$files = @(git -C $root ls-files)
if ($LASTEXITCODE -ne 0) { throw 'Unable to list publication candidates.' }

$approved = '^(?:LICENSE|\.gitignore|\.gitattributes|\.github/workflows/[A-Za-z0-9-]+\.ya?ml|[A-Za-z0-9-]+\.(?:cs|csproj|md|ps1)|docs/[A-Za-z0-9-]+\.md|src/Quantico\.slnx|src/Quantico\.Core/(?:Quantico\.Core\.csproj|(?:Application|Contracts|OpenSsl|Reporting|Windows)/[A-Za-z0-9-]+\.cs)|src/Quantico\.Desktop/(?:[A-Za-z0-9.-]+\.(?:cs|csproj|axaml)|(?:Views|ViewModels|Services|Models)/[A-Za-z0-9.-]+\.(?:cs|axaml))|tests/(?:[A-Za-z0-9-]+\.ps1|(?:AssessmentTests|DesktopTests)/[A-Za-z0-9-]+\.(?:cs|csproj)))$'
$unexpected = $files | Where-Object {
    $_ -cnotmatch $approved -or $_ -match '(?i)(?:-public-report|\.local\.|\.user\.|\.generated\.)'
}
if ($unexpected) { throw 'An unexpected file or local artifact is tracked.' }

$entries = @(git -C $root ls-files --stage)
if ($LASTEXITCODE -ne 0 -or ($entries | Where-Object { $_ -notmatch '^100(644|755) ' })) {
    throw 'Only regular tracked files are allowed.'
}
$text = @(git -C $root grep --cached -Il -e '.' -- | ForEach-Object { $_ -replace '^:', '' })
if ($LASTEXITCODE -ne 0 -or (Compare-Object ($files | Sort-Object) ($text | Sort-Object))) {
    throw 'A tracked file is empty, binary, or cannot be inspected as text.'
}

$pattern = '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----|github_pat_[[:alnum:]_]{20,}|gh[pousr]_[[:alnum:]]{20,}|sk-proj-[[:alnum:]_-]{20,}|AKIA[A-Z0-9]{16}'
git -C $root grep --quiet --cached -E -e $pattern --
if ($LASTEXITCODE -ne 1) { throw 'The tracked-content secret scan matched a credential signature or failed.' }
Write-Host 'Publication boundary checks passed.'
exit 0
