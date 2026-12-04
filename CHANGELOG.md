# Changelog

## Unreleased

- Adds the portable Windows x64 Avalonia desktop app, shared workspace locking, typed progress and cancellation, local assessment history, and packaged desktop validation.

- Extracts a shared .NET 10 assessment library with typed progress, consent, findings, history, cleanup, and privacy export services. Retains the existing CLI and worker protocol.

- Adds a unified CLI acceptance harness for both Windows x64 package flavors, with isolated cancellation, opt-in machine-key validation, resource inventory checks, and offline JSON and HTML run reports.
- Runs native-only packaged acceptance in GitHub Actions and supports separate local live OpenSSL and browser checks.

- Isolates OpenSSL server controls in per-handshake workers and records bounded numeric OpenSSL error codes and categories.
- Compares the OpenSSL transcript against an independent loopback record capture and adds packaged runtime and offline browser acceptance checks.

- Verifies TLS protocol, cipher suite, group, and signature scheme from wire and endpoint evidence. Records missing or conflicting evidence separately.
- Adds matched ECDSA profiles and independent in-memory OpenSSL controls. Separates laboratory and system trust observations.
- Adds offline local and sanitized dashboards with structured evidence, run metadata, filtering, sorting, and cleanup reporting.
- Adds a returning interactive menu, report opening, build information, and an explicit exit code for failed automatic export.
- Strengthens publication boundaries and adds regression tests for evidence, recovery, reporting, and unsafe staged artifacts.

- Added guided and unattended readiness assessment commands with operation-scoped prerequisite checks and classifications.
- Automated short-lived laboratory identities, current-user CNG lease recovery, certificate import, and dynamic loopback testing.
- Preserved the Schannel/OpenSSL regression matrix and added targeted profiles, ClientHello decoding, and local event correlation.
- Integrated local HTML, JSON, CSV, and sanitized report generation with the native privacy exporter.
- Added non-elevated readiness tests and a Windows x64 distribution script.

## 2026-12-04

- Added `--export-public` to project structured local evidence into sanitized CSV, JSON, Markdown, HTML, and text reports.
- Added report-scoped certificate and key-container aliases, allowlisted fields, and a final scan that blocks unsafe exports.
- Added optional sanitized matrix export and reduced new Schannel event files to the event identifiers and local timing metadata needed for correlation.
- Added synthetic privacy tests, a read-only GitHub Actions validation workflow, and publication checks for generated evidence and common credential signatures.
- Documented the privacy model, limitations, and explicit sharing workflow. Original evidence and generated reports stay local.
