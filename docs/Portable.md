# QUANTICO portable quick start

Post-quantum cryptographic readiness assessment for Windows. These Windows x64 packages are intended for validation during active pre-release development.

1. Verify the archive against the adjacent SHA-256 file and extract it to a writable local folder.
2. Run Quantico.Desktop.exe for the desktop or Quantico.exe for the CLI. Framework-dependent packages require the .NET 10 x64 runtime. Self-contained packages include the runtime.
3. Start with Quick assessment. The desktop defaults to Native only. To run OpenSSL-dependent TLS profiles, select a trusted OpenSSL 3.5+ installation in Settings or provide its path with the CLI.
4. Keep local evidence private. Use the sanitized report for review before sharing.

Results are specific to the tested platform, provider and protocol profile. Native key operations do not establish TLS interoperability. The AES-128 evidence discrepancy QNT-023 remains unresolved. OpenSSL is installed separately.

Original author: Rui Ferreira. Developed and maintained by Iteração. The project MIT terms are in LICENSE. Third-party acknowledgements are in THIRD-PARTY-NOTICES.md and the supporting files in third-party-notices.
