# QUANTICO 1.1.0-preview.1 portable quick start

QUANTICO assesses post-quantum cryptographic readiness on Windows x64. Start with the self-contained desktop ZIP. Use a framework-dependent ZIP if the .NET 10 x64 runtime is already installed. No installer is needed.

## Unsigned technical preview

The QUANTICO executables are unsigned. Windows SmartScreen may show a warning and antivirus products may report heuristic or behavioural detections. Those detections have not necessarily been independently determined to be false positives. Obtain packages only from the official [QUANTICO GitHub releases](https://github.com/iteracao/quantico/releases). Verify SHA-256 before execution. Checksums confirm integrity against the published values. They do not provide the publisher authentication of a trusted digital signature. Keep antivirus protection enabled.

## Verify the ZIP

Download the ZIP and SHA256SUMS.txt into the same folder. In PowerShell, substitute the name of the ZIP you downloaded.

```powershell
$file = 'QUANTICO-Desktop-1.1.0-preview.1-win-x64-self-contained.zip'
$line = @(Get-Content -LiteralPath 'SHA256SUMS.txt' | Where-Object { $_ -match ('^[a-fA-F0-9]{64}  ' + [regex]::Escape($file) + '$') })
if ($line.Count -ne 1 -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $line[0].Substring(0,64)) {
    throw 'The ZIP did not match the published SHA-256 checksum.'
}
```

## Desktop

1. Extract the complete ZIP into a dedicated writable local directory.
2. Launch Quantico.Desktop.exe. Approve workspace creation if you want to run assessments there.
3. Start with a Native-only Quick assessment. Use Full for operational evidence and additional eligible tests.
4. To include peer TLS probes, turn off Native only and select a trusted OpenSSL 3.5+ executable in Settings. OpenSSL is installed separately.
5. Review the findings and use Reports to generate a sanitized copy before sharing.

## CLI

Run these commands from the extracted CLI folder. Setup requests explicit consent. Quick collects inventory and does not execute laboratory operations. The CLI discovers OpenSSL when no explicit path is supplied, so its Quick command can inspect an installed peer. Use the desktop Native-only mode when you want to skip peer discovery entirely.

```powershell
.\Quantico.exe --version --full
.\Quantico.exe doctor
.\Quantico.exe setup --yes
.\Quantico.exe assess --quick
.\Quantico.exe assess --full --openssl 'C:\path\to\openssl.exe'
.\Quantico.exe report
.\Quantico.exe export
```

Full assessments can create temporary QUANTICO-owned laboratory identities. Standard-user assessments run without administrator privileges. Explicit machine-key mode requires elevation and consent. Use Desktop Settings recovery or the CLI cleanup command on the same workspace to recover tracked laboratory resources. Run one assessment at a time and avoid overlapping CLI and desktop assessments.

## Interpretation and limitations

Results are specific to the tested platform, provider and protocol profile. Native key operations do not establish TLS interoperability. Missing dependencies, unsupported algorithms, incomplete evidence and observed incompatibilities are reported separately. QNT-023, the AES-128 evidence discrepancy, remains unresolved. Schannel ML-DSA limitations apply to the observed profiles. Broader Windows coverage, concurrent sessions, unexpected termination recovery and elevated machine-key scenarios need further validation. This preview is for technical evaluation and does not constitute certification.

Original author: Rui Ferreira. Developed and maintained by Iteração. The project MIT terms are in LICENSE. Third-party acknowledgements are in THIRD-PARTY-NOTICES.md and the supporting files in third-party-notices.
