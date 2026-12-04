# CLI acceptance coverage

Run `Test-Acceptance.ps1` from the repository root. The harness records test IDs, expected and observed outcomes, duration, skips and failures. Machine-specific evidence stays in the temporary workspace and never becomes a GitHub Actions artifact.

| Requirement | Coverage |
| --- | --- |
| QNT-026 | Reuses the existing suites, verifies both package layouts and checksums, validates version and full Git revision, and runs packaged CLI commands. |
| QNT-027 | Supplies an absent path and reuses the regression executable as an outdated OpenSSL stand-in. Uses a compatible installed OpenSSL executable when selected. |
| QNT-028 | Tests cancellation in an isolated console, idempotent cleanup and preservation of evidence. Compares certificate stores and QUANTICO CNG key inventories and checks leases, child processes and observed listeners. Elevated mode additionally checks the machine CNG scope and requires explicit consent and an elevated token. |
| QNT-029 | Reuses the worker and offline Edge checks. Separates capability skips from assertion failures and writes standalone JSON and HTML reports. Hosted CI runs the native-only package variants. |

Quick mode verifies both distributions and the quick CLI path without running TLS exchanges. Full mode exercises the original diagnostic workflows through the packaged executable. With a compatible OpenSSL installation, the worker test checks a mismatched runtime, stops a listening worker, verifies that its port can be rebound, and checks a classified protocol error from a fresh worker. The browser test opens both generated dashboards with the browser network emulated offline.

Resource snapshots cover `My` and `Root` in the current-user and local-machine certificate stores, and known QUANTICO laboratory keys in the tested CNG scope. They are compared in memory. An unrelated certificate change during the run can fail this assertion. Child and listener sampling observes active processes and ports during the full CLI run. Brief processes can exit between samples. Workspace-scoped process checks and exact worker port rebinding supplement the sampled inventory.

Cancellation uses a controlled OpenSSL version fixture to signal readiness in a prerequisite operation. With a compatible OpenSSL peer, a second check waits for the full assessment to enter certificate probes and verifies that the interrupted assessment remains available. The harness sends a real Windows Ctrl+C and checks for CLI exit 130 in both cases. The regression suite also exercises interrupted laboratory-key recovery. QNT-023 remains an [open research finding](RSA-Cipher-Evidence.md).
