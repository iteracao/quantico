# Contributing to QUANTICO

Use a Windows x64 checkout with the .NET 10 SDK. OpenSSL 3.5+ is optional for native work and required for the OpenSSL-dependent acceptance cases.

Run the Release build with warnings treated as errors, then run the checks relevant to your change. The [desktop guide](docs/Desktop.md) and [CLI acceptance guide](docs/CLI-Acceptance.md) contain reproducible commands.

For a reproducible issue, include the QUANTICO build, Windows edition, display version and build, process elevation, assessment mode, relevant component versions, the expected result, and the observed classification. If OpenSSL was requested, include its version when available. Share only reviewed sanitized reports or screenshots with sensitive details removed. Keep private keys, confidential certificates, private logs, personal identifiers, internal addresses, and sensitive paths out of public issues. Use the private reporting process for security-sensitive findings. [Security policy](SECURITY.md)

Keep conclusions scoped to the observed profile. Coverage changes and unsupported configurations should remain visible. Add a regression test when a change affects a recorded classification or a public report boundary.
Technical preview feedback is welcome on [GitHub Issues](https://github.com/iteracao/quantico/issues), including application defects, Windows compatibility, cryptographic capability or TLS findings, portability, operational improvements and feature suggestions. For SmartScreen or antivirus findings, include the product and exact detection label if available. A detection is not assumed to be a false positive.
