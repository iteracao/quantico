$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$files = @(git -C $root ls-files)
if ($LASTEXITCODE -ne 0) { throw 'Unable to list publication candidates.' }

$private = $files | Where-Object {
    $_ -match '(?i)(^|/)(?:bin/|obj/|dist/|key-leases/|local-evidence/|public-reports/|tls-(?:matrix|results)-[^/]+/|\.env(?:$|\.))' -or
    $_ -match '(?i)(?:-public-report\.[^/]+|\.(?:log|pfx|p12|key|pem|cer|crt|pvk|snk|evtx|pcap|pcapng|etl|dmp|der|csr|jks|keystore|kdbx|lease))$'
}
if ($private) { throw 'A generated report, evidence, build, or credential file is tracked.' }

$pattern = '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----|github_pat_[[:alnum:]_]{20,}|gh[pousr]_[[:alnum:]]{20,}|sk-proj-[[:alnum:]_-]{20,}|AKIA[A-Z0-9]{16}'
git -C $root grep --quiet --cached -E -e $pattern --
if ($LASTEXITCODE -ne 1) { throw 'The tracked-content secret scan matched a credential signature or failed.' }
Write-Host 'Publication boundary checks passed.'
exit 0
