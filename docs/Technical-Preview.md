# QUANTICO 1.1.0-preview.1 — Technical Preview

This first public technical preview is intended to evaluate QUANTICO across Windows machines and virtual environments, collect reproducible cryptographic evidence, and inform Phase IV operational hardening. QUANTICO combines native API checks, repeatable laboratory probes and report generation in one workflow.

## Highlights

- Native Windows CNG and Schannel assessment, including scoped ML-DSA and ML-KEM operations.
- Separate evidence for availability, registration, enablement, operational support and interoperability.
- Optional OpenSSL peer verification, Quick and Full assessments, desktop and CLI front ends.
- Assessment history, HTML, JSON and CSV reports, and sanitized sharing.
- Portable Windows x64 operation and local-first evidence collection.

## Download

| Package | Use |
| --- | --- |
| QUANTICO-Desktop-1.1.0-preview.1-win-x64-self-contained.zip | Recommended desktop package. Includes the .NET runtime. |
| QUANTICO-Desktop-1.1.0-preview.1-win-x64-framework-dependent.zip | Smaller desktop package for an installed .NET 10 x64 runtime. |
| QUANTICO-CLI-1.1.0-preview.1-win-x64-self-contained.zip | Command-line package with the runtime. |
| QUANTICO-CLI-1.1.0-preview.1-win-x64-framework-dependent.zip | Smaller command-line package for an installed .NET 10 x64 runtime. |

Verify each archive against SHA256SUMS.txt. See the [portable quick start](https://github.com/iteracao/quantico/blob/v1.1.0-preview.1/docs/Portable.md).

## Digital signature notice

QUANTICO executables are unsigned. Windows SmartScreen can warn and antivirus products can report heuristic or behavioural detections. Such detections have not necessarily been independently established as false positives. Download only from [the official GitHub repository](https://github.com/iteracao/quantico/releases), verify SHA-256 before execution, and keep antivirus protection enabled. Checksums verify package integrity against published values. They do not establish the publisher identity provided by trusted signatures.

## Development status and known limitations

This preview is for technical evaluation. Observations apply to the tested Windows build, provider, configuration and profile. They do not constitute security certification. A missing dependency, unsupported algorithm and observed incompatibility represent different findings.

Schannel ML-DSA authentication limitations apply to previously observed profiles. QNT-023 remains unresolved. One assessment at a time is recommended. Avoid overlapping CLI and desktop assessments. Cross-process coordination beyond the existing workspace lock, unexpected termination recovery, elevated machine-key acceptance and wider Windows compatibility need more validation. Signing and antivirus vendor validation are planned for later releases.

## Feedback and contributions

Use [GitHub Issues](https://github.com/iteracao/quantico/issues) with the release version, Windows edition and build, elevation, assessment mode, peer version and steps to reproduce. Share only reviewed sanitized reports and privacy-safe screenshots.

## Licence and authorship

Developed and maintained by Iteração – Sistemas e Soluções Informáticas, Lda. Original author: Rui Ferreira. Copyright © 2026 Iteração – Sistemas e Soluções Informáticas, Lda. Licensed under MIT.
