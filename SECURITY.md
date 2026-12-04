# Security and privacy

QUANTICO targets local interoperability diagnostics. The TLS listener binds to IPv4 loopback, and the certificate store is opened read-only. The scripts use existing certificates and may need elevation to use machine-scope keys.

Review diagnostics before sharing. Send the smallest reproduction needed and redact machine names, account names, local paths, certificate identifiers, and unrelated event records. Share public certificates only when needed. Keep private keys, PFX bundles, passwords, and raw diagnostic directories out of commits, issues, and public attachments.

For a vulnerability in QUANTICO, use GitHub's private vulnerability reporting if available. If it is unavailable, contact a repository maintainer privately before making a public report. For Windows or Schannel behavior, use the relevant Microsoft reporting channel.

## Report export and publication

Use the native public exporter before sharing structured diagnostics. It omits known private metadata, replaces designated certificate and container identifiers with report-scoped aliases, and blocks unrecognized fields or unsafe output. Raw traces and diagnostic files remain local. Export only creates a file on the machine. Review it before sharing.

See [PRIVACY.md](PRIVACY.md) for the input schema, guarantees, and limitations. The repository checks tracked filenames and common credential signatures and runs synthetic privacy tests. These checks complement review of the exact staged content. Never force-add raw evidence or secret-bearing files.

## Automated assessment boundaries

Assessment binds only IPv4 loopback on operating-system-assigned ports. Generated certificates identify localhost and are held in memory. Named CNG keys use the Microsoft Software Key Storage Provider with a QUANTICO ownership marker. Normal completion removes them. After interruption, `cleanup` opens lease manifests exclusively, verifies the key marker, and retains active or unverifiable entries. Use the same account and workspace for recovery.

Setup requires consent and prepares the local workspace only. The optional elevated machine-key mode additionally requires `--full --machine-keys --yes`. The automated assessment does not write Windows certificate stores, trust stores, IIS bindings, feature flags, or system policies. The optional machine-key path has not been integration-tested. Dependency discovery executes a locally installed OpenSSL candidate. Independent server controls load matching OpenSSL 3 libraries adjacent to that executable, use IPv4 loopback, and keep the generated private key in memory. Use trusted installations and supply `--openssl FILE` if PATH or package discovery could select a different copy.

Each independent OpenSSL server handshake runs in a separate worker under the invoking user's identity. The worker loads an adjacent DLL pair and checks its OpenSSL version against the executable. The parent applies a deadline, terminates a stuck worker, and starts the next case in a fresh process. The worker also watches for closure of its parent pipe. Process isolation limits the impact of a crash or corrupted native state. The selected OpenSSL installation still requires the same trust as other code run by the invoking user.

The acceptance harness uses newly created workspaces and packaged binaries. Its Ctrl+C check sends the event only from a dedicated Windows console. It takes read-only certificate and laboratory-key inventories before and after each package run, and retains the workspace if cleanup cannot be verified. Machine-key acceptance requires an elevated PowerShell session and `-AuthorizeMachineKeys`. Hosted checks use current-user scope.

## Desktop operation boundaries

Desktop and current CLI processes hold the same workspace lock during assessment or recovery. Existing laboratory ownership checks still apply. Desktop machine keys require separate consent and an already elevated token. Report opening and export require user action, and isolated OpenSSL server controls execute through the packaged child-process entry point. [Desktop guide](docs/Desktop.md)
