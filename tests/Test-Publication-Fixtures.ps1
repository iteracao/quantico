$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('quantico-publication-fixture-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path (Join-Path $root 'tests')
try {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Test-Publication.ps1') -Destination (Join-Path $root 'tests')
    git -C $root init --quiet --template=
    if ($LASTEXITCODE -ne 0) { throw 'Fixture Git initialization failed.' }
    Set-Content -LiteralPath (Join-Path $root 'README.md') -Value '# Synthetic source fixture'
    git -C $root add -- README.md tests/Test-Publication.ps1
    if ($LASTEXITCODE -ne 0) { throw 'Unable to stage fixture source.' }

    $shell = (Get-Process -Id $PID).Path
    $guard = Join-Path $root 'tests/Test-Publication.ps1'
    $null = & $shell -NoProfile -ExecutionPolicy Bypass -File $guard
    if ($LASTEXITCODE -ne 0) { throw 'The guard rejected approved source.' }

    foreach ($fixture in @('accidental.zip', 'lab.local.md', 'Disguised.md')) {
        $path = Join-Path $root $fixture
        [IO.File]::WriteAllBytes($path, [byte[]](0, 1, 2, 3))
        git -C $root add -- $fixture
        if ($LASTEXITCODE -ne 0) { throw 'Unable to stage an unsafe test fixture.' }
        $prior = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { $null = & $shell -NoProfile -ExecutionPolicy Bypass -File $guard 2>&1 }
        finally { $ErrorActionPreference = $prior }
        if ($LASTEXITCODE -eq 0) { throw 'The guard accepted a synthetic local artifact or disguised binary.' }
        git -C $root rm --cached --quiet -- $fixture
        if ($LASTEXITCODE -ne 0) { throw 'Unable to clear test fixture from the index.' }
        Remove-Item -LiteralPath $path
    }
    Write-Host 'Publication rejection fixtures passed.'
}
finally {
    $target = (Resolve-Path -LiteralPath $root).Path
    if ($target -eq $root -and (Split-Path $target -Leaf) -like 'quantico-publication-fixture-*') {
        Remove-Item -LiteralPath $target -Recurse -Force
    }
}
exit 0
