# Security and privacy

QUANTICO targets local interoperability diagnostics. The TLS listener binds to IPv4 loopback, and the certificate store is opened read-only. The scripts use existing certificates and may need elevation to use machine-scope keys.

Review diagnostics before sharing. Send the smallest reproduction needed and redact machine names, account names, local paths, certificate identifiers, and unrelated event records. Share public certificates only when needed. Keep private keys, PFX bundles, passwords, and raw diagnostic directories out of commits, issues, and public attachments.

For a vulnerability in QUANTICO, use GitHub's private vulnerability reporting if available. If it is unavailable, contact a repository maintainer privately before making a public report. For Windows or Schannel behavior, use the relevant Microsoft reporting channel.

## Report export and publication

Use the native public exporter before sharing structured diagnostics. It omits known private metadata, replaces designated certificate and container identifiers with report-scoped aliases, and blocks unrecognized fields or unsafe output. Raw traces and diagnostic files remain local. Export only creates a file on the machine. Review it before sharing.

See [PRIVACY.md](PRIVACY.md) for the input schema, guarantees, and limitations. The repository checks tracked filenames and common credential signatures and runs synthetic privacy tests. These checks complement review of the exact staged content. Never force-add raw evidence or secret-bearing files.
