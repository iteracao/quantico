# Contributing to QUANTICO

Use a Windows x64 checkout with the .NET 10 SDK. OpenSSL 3.5+ is optional for native work and required for the OpenSSL-dependent acceptance cases.

Run the Release build with warnings treated as errors, then run the checks relevant to your change. The [desktop guide](docs/Desktop.md) and [CLI acceptance guide](docs/CLI-Acceptance.md) contain reproducible commands.

For a reproducible issue, include the QUANTICO build, Windows build, assessment mode, relevant component versions, the expected result and the observed classification. Keep machine-specific evidence, private paths, certificates, and identifiers out of public issues. Review sanitized reports before sharing. Send security-sensitive findings through the process described in [SECURITY.md](SECURITY.md).

Keep conclusions scoped to the observed profile. Coverage changes and unsupported configurations should remain visible. Add a regression test when a change affects a recorded classification or a public report boundary.
