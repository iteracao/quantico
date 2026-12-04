# Roadmap

## Phase I complete

The initial CLI, readiness probes, interoperability matrix and privacy exporter established the evidence and reporting baseline.

## Phase II complete

The shared assessment and reporting API and the separate CLI adapter passed independent architectural review. The validated CLI and its packages use the shared engine.

- Windows prerequisite discovery, interactive and unattended assessment, and consent-based local workspace setup.
- Automatic short-lived localhost identities, manifest-based recovery, native credential acquisition, and reproducible loopback tests.
- Preserved diagnostic commands and the 24-case regression matrix. Full assessment records requested, offered, and wire-selected TLS parameters, adds matched ECDSA and OpenSSL controls, and produces local and sanitized offline dashboards.
- Framework-dependent and self-contained Windows x64 packaging, non-elevated regression tests, and unified CLI acceptance with separate opt-in elevated mode.

## Phase III complete: Desktop application and reporting

The desktop app consumes the shared assessment and reporting API. Phase III delivers saved assessment context, recorded coverage and independently styled verdicts, including exclusions and missing dependencies. Desktop and offline HTML use the same classification colors and native error decoding. Follow-up review covers presentation under different DPI settings and historical evidence combinations.

Phase III tracks the following integration requirements:

- **QNT-030** Prevent conflicting assessment and recovery operations against the same workspace.
- **QNT-031** Handle exception-based cancellation and structured cancellation results consistently, including partial evidence from an interrupted assessment.
- **QNT-032** Run filesystem and reporting operations away from the graphical UI thread.
- **QNT-033** Include the isolated OpenSSL worker host in desktop distributions and validate it from the installed package.

## Independent research

- **QNT-023** The RSA cipher discrepancy remains unresolved. Reproduce the disagreement between the OpenSSL transcript and loopback records with another OpenSSL distribution and an external packet capture. Keep RSA pass-rate expectations scoped to independently corroborated evidence. This research is independent of desktop integration.

## Branding and licensing consolidation

Consistent product and attribution metadata, offline licence access, a public screenshot gallery, and portable redistribution notices establish the next review baseline.

## Public technical preview

- **Completed and published on December 4, 2026.** [QUANTICO 1.1.0-preview.1](https://github.com/iteracao/quantico/releases/tag/v1.1.0-preview.1)
- Four Windows x64 portable distributions are available. The desktop and CLI each have a self-contained and a framework-dependent package.
- Third-party redistribution review is complete for the dependency versions included in the published packages.
- Real-world Windows compatibility, portability and interoperability testing is the current milestone.

## Phase IV — Operational Hardening

Phase IV is planned and awaits separate approval. Its scope includes operational behavior across sessions, recovery and persistence under interruption, and broader Windows and display-scaling coverage. The current milestone will inform those priorities.

Trusted digital signing and antivirus validation remain future work, along with wider community validation and stable release preparation.

## Further research and validation
- Expand effective-policy and servicing attribution across Windows builds and provider versions. Add more experimental checks for each SLH-DSA and composite ML-DSA variant.
- Extend the acceptance matrix across supported Windows and OpenSSL builds. Add CA-issued chain and alternate provider controls to separate authentication, trust, and eligibility. Extend bidirectional interoperability to additional TLS stacks.
- Add a signed distribution and repeatable package verification when the release process is approved. Keep results local and require separate authorization for sharing.
