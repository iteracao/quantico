$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$files = @(git -C $root ls-files)
if ($LASTEXITCODE -ne 0) { throw 'Unable to list publication candidates.' }

$approved = '^(?:LICENSE|Directory[.]Build[.]props|\.gitignore|\.gitattributes|\.github/workflows/[A-Za-z0-9-]+\.ya?ml|[A-Za-z0-9-]+\.(?:cs|csproj|md|ps1)|docs/[A-Za-z0-9-]+\.md|src/Quantico\.slnx|src/Quantico\.Core/(?:Quantico\.Core\.csproj|(?:Application|Contracts|OpenSsl|Reporting|Windows)/[A-Za-z0-9-]+\.cs)|src/Quantico\.Desktop/(?:[A-Za-z0-9.-]+\.(?:cs|csproj|axaml)|(?:Views|ViewModels|Services|Models)/[A-Za-z0-9.-]+\.(?:cs|axaml))|tests/(?:[A-Za-z0-9-]+\.ps1|(?:AssessmentTests|DesktopTests)/[A-Za-z0-9-]+\.(?:cs|csproj)))$'
$approvedAssets = @{
    'src/Quantico.Desktop/Quantico.ico' = '4ab2ec3049d7a7dfe09fc381650c232122640b5f'
    'docs/assets/branding/repository-banner.png' = '02021d32af568dfb8b75c6d4d5e08dc56145a3df'
    'docs/assets/branding/shield.png' = '3b3fd2b7556ef017c8c7cdd4d89c65b65d925575'
    'docs/assets/branding/social-preview.png' = '9756b1b08b650d97d3e9fa5a39e95ae7efbb785d'
    'docs/assets/screenshots/about.png' = 'ac98ac8030d5f0b2d4b9578b9c475c16f66a3bb1'
    'docs/assets/screenshots/assessment.png' = 'be8463d8bcc9e32a16bcd51a7af0ccfe00fcb87e'
    'docs/assets/screenshots/environment.png' = '06a2957c64910be267c0c14c25e1e7a9152b6104'
    'docs/assets/screenshots/findings.png' = '2b9e40e8e7722cfd3f131082e8baadbfa86f4aef'
    'docs/assets/screenshots/history.png' = 'f4aaf1a72e9fd7d784efa13ae5bdbec82c5b2a9f'
    'docs/assets/screenshots/overview-dark.png' = 'fd0f3c0bbf5dfb55964f249e2947ca24950c94a0'
    'docs/assets/screenshots/overview-light.png' = '0d504be18424e7a5fdffc0ab4157329bb80b813b'
    'docs/assets/screenshots/readiness.png' = '3ea69e9f1d64b877c4189a320a3857589ac29a2b'
    'docs/assets/screenshots/sanitized-report.png' = '9fd57d2040c8f2a73a8cde402091ef1c08ff6b83'
    'docs/assets/screenshots/tls-matrix.png' = '068dcd20f0e2b2dbe17dda487555092f7676e660'
}
$unexpected = $files | Where-Object {
    ($_ -cnotin $approvedAssets.Keys -and $_ -cnotmatch $approved) -or $_ -match '(?i)(?:-public-report|\.local\.|\.user\.|\.generated\.)'
}
if ($unexpected) { throw 'An unexpected file or local artifact is tracked.' }

$entries = @(git -C $root ls-files --stage)
if ($LASTEXITCODE -ne 0 -or ($entries | Where-Object { $_ -notmatch '^100(644|755) ' })) {
    throw 'Only regular tracked files are allowed.'
}
$text = @(git -C $root grep --cached -Il -e '.' -- | ForEach-Object { $_ -replace '^:', '' })
if ($LASTEXITCODE -ne 0 -or (Compare-Object ($files | Where-Object { $_ -cnotin $approvedAssets.Keys } | Sort-Object) ($text | Where-Object { $_ -cnotin $approvedAssets.Keys } | Sort-Object))) {
    throw 'A tracked file is empty, binary, or cannot be inspected as text.'
}

# Require the exact reviewed artwork before allowing any staged binary asset.
foreach ($asset in $approvedAssets.Keys | Where-Object { $_ -cin $files }) {
    $blob = git -C $root rev-parse ":${asset}"
    if ($LASTEXITCODE -ne 0 -or $blob -cne $approvedAssets[$asset]) {
        throw 'A staged branding asset differs from the reviewed image.'
    }
}

$pattern = '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----|github_pat_[[:alnum:]_]{20,}|gh[pousr]_[[:alnum:]]{20,}|sk-proj-[[:alnum:]_-]{20,}|AKIA[A-Z0-9]{16}'
git -C $root grep --quiet --cached -E -e $pattern --
if ($LASTEXITCODE -ne 1) { throw 'The tracked-content secret scan matched a credential signature or failed.' }
Write-Host 'Publication boundary checks passed.'
exit 0
