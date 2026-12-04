# Changelog

## 2026-12-04

- Added `--export-public` to project structured local evidence into sanitized CSV, JSON, Markdown, HTML, and text reports.
- Added report-scoped certificate and key-container aliases, allowlisted fields, and a final scan that blocks unsafe exports.
- Added optional sanitized matrix export and reduced new Schannel event files to the event identifiers and local timing metadata needed for correlation.
- Added synthetic privacy tests, a read-only GitHub Actions validation workflow, and publication checks for generated evidence and common credential signatures.
- Documented the privacy model, limitations, and explicit sharing workflow. Original evidence and generated reports stay local.
