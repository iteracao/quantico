# Security and privacy

QUANTICO targets local interoperability diagnostics. The TLS listener binds to IPv4 loopback, and the certificate store is opened read-only. The scripts use existing certificates and may need elevation to use machine-scope keys.

Review diagnostics before sharing. Send the smallest reproduction needed and redact machine names, account names, local paths, certificate identifiers, and unrelated event records. Share public certificates only when needed. Keep private keys, PFX bundles, passwords, and raw diagnostic directories out of commits, issues, and public attachments.

For a vulnerability in QUANTICO, use GitHub's private vulnerability reporting if available. If it is unavailable, contact a repository maintainer privately before making a public report. For Windows or Schannel behavior, use the relevant Microsoft reporting channel.
