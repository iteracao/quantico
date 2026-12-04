# QUANTICO

![QUANTICO shield and product name on a navy banner](docs/assets/branding/repository-banner.png)

[![Build and acceptance](https://github.com/iteracao/quantico/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/iteracao/quantico/actions/workflows/verify.yml)
[![MIT licence](https://img.shields.io/badge/license-MIT-087644)](LICENSE)
![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-245DCE)
![Framework: .NET 10](https://img.shields.io/badge/framework-.NET%2010-245DCE)
![Status: active development, pre-release](https://img.shields.io/badge/status-active%20development%20%2F%20pre--release-43546A)

QUANTICO is an open-source, evidence-based post-quantum cryptographic readiness assessment tool for Windows. It evaluates Windows CNG capabilities, operational key and signature support, and Schannel TLS interoperability through optional OpenSSL verification. Repeatable assessments collect and classify evidence that would otherwise require several separate manual checks.

![QUANTICO Overview in Dark theme displaying synthetic assessment evidence](docs/assets/screenshots/overview-dark.png)

*The desktop examples use synthetic demonstration evidence. See the [screenshot gallery](docs/Screenshots.md).*

## Technical preview

QUANTICO 1.1.0-preview.1 is intended for real-world Windows compatibility, portability and interoperability evaluation before Phase IV. Download the [technical preview](https://github.com/iteracao/quantico/releases/tag/v1.1.0-preview.1). The self-contained desktop ZIP is recommended for most users. The release page also provides a smaller framework-dependent desktop ZIP and both CLI formats.

The preview executables are unsigned. SmartScreen and antivirus products may display warnings or heuristic detections. Download only from the official repository, [verify SHA-256](docs/Portable.md#verify-the-zip) and keep antivirus protection enabled. Share reproducible observations using the [contribution guidance](CONTRIBUTING.md) and review the [known limitations](#known-limitations).

## What QUANTICO measures

| Readiness | Evidence |
| --- | --- |
| Available | A component or provider exposes the algorithm capability. |
| Registered | The platform or protocol recognizes its name, OID, or wire identifier. |
| Enabled | Effective configuration or an application advertisement permits its use. |
| Operational | A scoped operation, such as signing or credential acquisition, succeeds. |
| Interoperable | Independent implementations complete the protocol using the intended algorithm. |

Evidence is specific to the OS build, process identity, configuration, and peer. A working CNG signature test and a successful Schannel credential acquisition are distinct from a negotiated TLS signature scheme.

## Capabilities and execution modes

- Inventory Windows cryptographic APIs, providers, component versions, configured TLS groups and registered identifiers.
- Test scoped native cryptographic operations and inspect Schannel credential acquisition.
- Compare requested, advertised and observed TLS parameters against an independent peer.
- Reopen historical assessments, compare like-for-like profiles and export sanitized offline reports.
- Recover tool-owned laboratory resources while preserving original evidence.

Quick collects capability and environment observations. Full adds laboratory operations and eligible TLS probes. **Native only** is the desktop default and intentionally excludes OpenSSL-dependent tests. Select a trusted OpenSSL 3.5+ installation to enable peer verification. A missing requested dependency is recorded separately from an intentional skip.

## Desktop application

QUANTICO Desktop is a portable Windows x64 Avalonia application backed by the same assessment engine as the CLI. Build its framework-dependent or self-contained ZIP with Build-DesktopDistribution.ps1 and launch Quantico.Desktop.exe. [Desktop guide and acceptance commands](docs/Desktop.md)

## Start here

On Windows x64, build the local framework-dependent distribution with `Build-Distribution.ps1`, extract it, and run `Quantico.exe` to open the menu. Install the [.NET 10 x64 runtime](https://dotnet.microsoft.com/download/dotnet/10.0) if it is missing. To run from source, build with the .NET 10 SDK and use `dotnet .\bin\Release\net10.0\QuantumDiagnostics.dll` in place of `Quantico.exe`.

~~~powershell
.\Quantico.exe --version
.\Quantico.exe doctor
.\Quantico.exe setup --yes
.\Quantico.exe assess --quick
.\Quantico.exe assess --full
.\Quantico.exe report
.\Quantico.exe export
.\Quantico.exe cleanup
~~~

| Command | Behavior |
| --- | --- |
| `doctor` | Checks Windows build, runtime, process elevation, store and provider access, loopback, workspace access, and OpenSSL. |
| `setup` | Creates the local workspace after consent. It reports dependencies to install manually. |
| `assess --quick` | Inventories capabilities and effective configuration without creating laboratory keys. |
| `assess --full` | Runs crypto and TLS interoperability tests. Plain `assess` also uses this mode. |
| `report` | Summarizes the latest saved run. |
| `export` | Creates a sanitized JSON file locally. Pass `--output FILE` to choose another supported format. |
| `cleanup` | Recovers abandoned, tool-owned CNG keys recorded in the workspace. Keeps assessment evidence. |

The default workspace is under the current user's local application data as `QUANTICO`. Pass `--data-dir DIRECTORY` to use another writable folder. Use the same identity and workspace for cleanup. The interactive menu returns after each operation and opens the latest local or sanitized HTML dashboard. Commands can run unattended. In a redirected session, no arguments prints help. `setup --yes` supplies explicit workspace consent.

### Prerequisites and recovery

Windows and a writable local folder are required for an automated assessment. IPv4 loopback and an available dynamically assigned port are required for TLS probes. Full interoperability requires OpenSSL 3.5 or later with the relevant schemes and groups. QUANTICO checks PATH, common installation directories, and Windows uninstall package metadata. Install or update OpenSSL from a trusted source, make it available on PATH, or pass `--openssl FILE`. Missing PQC capability is a result. Independent tests continue when OpenSSL or an individual algorithm is unavailable.

The assessment automatically prepares one-day localhost RSA, ECDSA P-256, and ML-DSA-44/65/87 laboratory identities. It tries ephemeral Windows CNG keys first and falls back to uniquely named temporary current-user keys when Schannel requires it. OpenSSL-generated keys are transferred to CNG in memory, with no PEM or PFX file. The assessment never adds certificates to a Windows store. A lease is flushed before a named key is created, and cleanup verifies ownership before deleting a key. Ctrl+C cancels the run. After an interrupted process, use `cleanup` to recover an abandoned lease.

When explicitly needed, `assess --full --machine-keys --yes` authorizes temporary CNG machine keys from an elevated process. It leaves the certificate stores untouched. Ordinary runs use the current user scope.

### Results and exit codes

The run writes an offline HTML dashboard and structured JSON under `local-evidence`. It writes a CSV only when TLS findings exist. A separate sanitized HTML dashboard is saved under `public-reports` when privacy checks pass. The dashboards include run and execution mode, completion state, recorded coverage counts, the five readiness levels, sortable and filterable tables, and expandable evidence. JSON adds optional `RunMode`, `ExecutionMode` and `RunCompletion` fields to the existing metadata record, plus optional allowlisted `WindowsEdition` and `StoreScope` on environment observations. Existing fields and TLS CSV columns retain their meanings. Older reports may lack run context. The local dashboard retains exact UTC timing and detailed diagnostics. The shareable dashboard uses a fresh report identifier and duration rounded down to seconds. Both stay on the selected filesystem until the user shares them.

| Status | Meaning |
| --- | --- |
| `PASS` | The scoped operation or evidence check succeeded. |
| `FAIL` | The operation did not succeed and a more specific classification was unavailable. |
| `NOT_SUPPORTED` | The provider or runtime rejected the capability as unsupported. |
| `NOT_ENABLED` | The capability was absent from the queried effective configuration. |
| `PREREQUISITE_MISSING` | A dependency prevented the test from running. |
| `ACCESS_DENIED` | The operation returned an access error. |
| `INCOMPATIBLE` | The peer baseline or tested TLS algorithm combination was rejected. |
| `SKIPPED` | The mode or a failed earlier stage omitted this test. |
| `INCONCLUSIVE` | The observation, timeout, or transport result was insufficient. |

Exit codes are `0` for successful execution without adverse findings, `1` for adverse findings or a blocked export, `2` for argument or authorization errors, `3` for an unmet mandatory prerequisite or unavailable workspace, `4` when an automatic sanitized export failed after local evidence was saved, and `130` for cancellation. During full probes cancellation preserves completed findings and cleanup results when the workspace remains writable. Since the primary goal is a measured assessment, exit 1 can accompany a complete report.

### Package and test locally

~~~powershell
.\Build-Distribution.ps1
.\Build-Distribution.ps1 -SelfContained
dotnet build -c Release -warnaserror
dotnet run --project tests/AssessmentTests -c Release -p:TreatWarningsAsErrors=true
pwsh -NoProfile -File ./tests/Test-Privacy.ps1
pwsh -NoProfile -File ./tests/Test-Publication.ps1
pwsh -NoProfile -File ./tests/Test-Publication-Fixtures.ps1
~~~

The framework-dependent ZIP is smaller and uses the installed .NET 10 x64 runtime. The optional self-contained ZIP includes the runtime and requires NuGet access to restore the runtime packs during packaging. Both still depend on Windows Schannel and external OpenSSL for full interoperability. Builds remain local under `dist`. Set `DOTNET_GENERATE_ASPNET_CERTIFICATE=false` before first-time manual SDK builds to suppress unrelated SDK development certificate creation. The packaging script and CI set it automatically.

Run packaged acceptance on Windows x64 with trusted OpenSSL 3.5+ and Microsoft Edge. Use a fresh output directory for each build.

~~~powershell
.\Build-Distribution.ps1 -OutputDirectory dist/acceptance
pwsh -NoProfile -File ./tests/Test-PackagedAcceptance.ps1 -Package ./dist/acceptance/quantico-win-x64-framework-dependent.zip -OpenSsl $opensslPath
~~~

The script extracts the ZIP outside the checkout, checks process interruption and native errors, runs the full packaged assessment, and opens both generated dashboards in an offline Edge session. It checks filtering, sort order in both directions, and expansion and collapse. It leaves the acceptance workspace local for review. The hosted build and privacy workflow runs the fast synthetic suite.

### Unified CLI acceptance

Run from the checkout in PowerShell on Windows x64 with the .NET 10 SDK and Git. Both distribution flavors are built by default. Supply an installed OpenSSL 3.5+ path for live peer tests. Edge is optional for browser checks.

~~~powershell
.\Test-Acceptance.ps1 -Mode Quick
.\Test-Acceptance.ps1 -Mode Full -OpenSsl $opensslPath
.\Test-Acceptance.ps1 -Mode Individual -Test Cancellation,Browser -Distribution FrameworkDependent
.\Test-Acceptance.ps1 -Mode Full -NativeOnly
# In a separately elevated PowerShell session, with consent for temporary machine keys
.\Test-Acceptance.ps1 -Mode Elevated -AuthorizeMachineKeys -NativeOnly
~~~

Quick runs the existing regression suites and packaged CLI smoke checks. Full adds packaged full assessment, Ctrl+C, native worker diagnostics, TLS evidence consistency and browser checks when supported. Individual mode runs the selected checks and required setup. Elevated mode runs the machine-key scenario only. The harness verifies a fresh ZIP against its SHA-256 sidecar, application version and complete embedded Git revision. A dirty checkout is identified in the report. The sidecar checks local package integrity.

Acceptance returns `0` when checks pass with any documented skips, `1` for assertion or harness failures, `2` for invalid options, or `3` for a mandatory environment or authorization prerequisite. These codes are separate from diagnostic verdicts. Native-only full assessment can return its documented peer-prerequisite code while still passing acceptance. Missing, outdated and compatible OpenSSL selections are tested without installing or changing dependencies. QNT-023 remains unresolved, and there is no required RSA AES-128 pass rate.

Standalone acceptance JSON and HTML are written to a fresh subfolder under `local-evidence` by default. `-ReportDirectory` overrides the destination. The temporary workspace is removed after a passing run by default. `-Retain Always` keeps packages, local evidence and logs, while `-Retain Never` removes the owned workspace even after a failure unless the resource inventory is unsafe or unverified. Hosted CI runs native-only packaged checks alongside the existing regression job. Elevated and installation-specific runs stay separate. See the [acceptance coverage and boundaries](docs/CLI-Acceptance.md).

## Source architecture

The .NET 10 solution is at [src/Quantico.slnx](src/Quantico.slnx). The CLI and future hosts share the same assessment and reporting services. Build all projects with **dotnet build src/Quantico.slnx -c Release -warnaserror**. Existing root build, packaging and acceptance commands remain supported. [Shared engine and integration guide](docs/Shared-Assessment-Engine.md)

## Current implementation

`QuantumDiagnostics` is a Windows console application written in C# for .NET 10 LTS.

- Lists and selects certificates from `LocalMachine\My`, opened read-only. Reports certificate metadata, extensions, and private-key association.
- Probes certificate key acquisition, CNG signing and verification, and inbound Schannel credential acquisition through native Windows APIs.
- Runs a repeatable TLS 1.3-only listener on `127.0.0.1:9443` through `SslStream`, with timestamped native and managed error reporting.
- Includes a two-certificate ML-DSA handshake script and a 24-case OpenSSL interoperability matrix with ClientHello decoding and Schannel event correlation.

Assessment is verified on Windows 11 26H2 build 26300.10075 with OpenSSL 3.5.3. The standalone 24-case regression matrix remains intact. Full mode includes 50 Schannel TLS 1.3 profiles, including both ECDSA certificate origins across four groups and two suites, plus a TLS 1.2 control. It also runs up to 24 OpenSSL-client-to-OpenSSL-server controls using RSA, ECDSA, and ML-DSA-65. Independent controls require matching OpenSSL 3 runtime DLLs next to the executable. If the DLLs are unavailable or incompatible, their status is reported separately. SLH-DSA and composite ML-DSA currently have provider discovery and representative signing probes. Full assessments were validated with standard and elevated process tokens using current-user keys. The optional machine-key path has not been integration-tested. Schannel event correlation is best effort. Exhaustive variants, CA-issued trust controls, and other TLS stacks remain on the roadmap. See the [ML-DSA-65 investigation](docs/Schannel-MLDSA.md) for measured results and the [draft Microsoft issue](Microsoft-Schannel-MLDSA-Issue.md) for a reproduction.

### Interpreting TLS evidence

Compare the requested tuple, the final ClientHello offer, and the selected protocol parameters. TLS 1.3 values come from the final ServerHello and server CertificateVerify. The TLS 1.2 control uses the ServerHello and signed ECDHE ServerKeyExchange. A PASS requires handshake completion, agreement between the server API and transcript on protocol and cipher, agreement with an independent loopback record capture on the ClientHello offer and ServerHello cipher, and evidence for the requested group and signature scheme. Missing or conflicting evidence is INCONCLUSIVE. An explicit native negotiation rejection can still be classified when a ClientHello was captured. A successful OpenSSL control narrows the comparison to the tested stacks and certificate contexts. See the [RSA cipher evidence investigation](docs/RSA-Cipher-Evidence.md). [TLS 1.3 specification](https://www.rfc-editor.org/rfc/rfc9846.html) · [IANA TLS parameters](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)

Windows custom-anchor laboratory trust, offline Windows system trust, and OpenSSL's default trust warnings are separate observations. The probes do not install roots. CA-issued trust controls remain on the roadmap.

## Build and run

Use Windows and the .NET 10 SDK. OpenSSL 3.5.3 was used for the interoperability scripts. Supply the executable path if OpenSSL is outside PATH.

~~~powershell
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
dotnet build -c Release
$app = '.\bin\Release\net10.0\QuantumDiagnostics.dll'
dotnet $app --list
$thumbprint = 'YOUR_40_HEX_CHARACTER_THUMBPRINT'
dotnet $app --native --thumbprint $thumbprint
dotnet $app --thumbprint $thumbprint
~~~

Select a server-authentication certificate whose private key is usable by the process. Run the server from the desired test identity. Stop it with Ctrl+C before starting another listener on the same port. The native mode exits without opening a socket. Its combined result is successful when both Schannel credential acquisitions and native signing checks pass.

From a second terminal, for an ML-DSA-65 listener:

~~~powershell
'' | openssl s_client -connect 127.0.0.1:9443 -servername localhost -tls1_3 -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 -sigalgs mldsa65 -brief
~~~

For an RSA listener, use `rsa_pss_rsae_sha256` in place of `mldsa65`. The client reports the negotiated group and signature scheme. Trust warnings are logged and tolerated by default in these local OpenSSL probes.

## Run the interoperability matrix

Use an elevated PowerShell. Set each variable to the thumbprint of the corresponding existing machine-store certificate. Choose RSA and two ML-DSA-65 certificates with the same intended server role. The historical matrix used a Windows-generated ML-DSA-65 certificate and an OpenSSL-generated certificate imported as PFX.

~~~powershell
$rsa = 'YOUR_RSA_THUMBPRINT'
$windowsMldsa = 'YOUR_WINDOWS_MLDSA_THUMBPRINT'
$opensslMldsa = 'YOUR_OPENSSL_MLDSA_THUMBPRINT'
.\Test-TlsMatrix.ps1 -RsaThumbprint $rsa -WindowsMldsaThumbprint $windowsMldsa -OpenSslMldsaThumbprint $opensslMldsa
~~~

For just the two hybrid ML-DSA-65 probes:

~~~powershell
.\Test-MldsaTls.ps1 -WindowsMldsaThumbprint $windowsMldsa -OpenSslMldsaThumbprint $opensslMldsa
~~~

Both scripts accept `-OpenSslPath`. The matrix writes a CSV, native probes, client traces, and server and event logs into a timestamped `tls-matrix-*` directory. Decode an existing OpenSSL `-msg` trace using `.\Test-TlsMatrix.ps1 -DecodeOnly -TracePath .\client-trace.log`.

The toolkit does not change Windows feature flags, certificate permissions, registry settings, or IIS configuration. Generated logs can contain account names, certificate identifiers, machine metadata, and event payloads. Treat them as local evidence, and share only redacted copies. See [SECURITY.md](SECURITY.md).

## Shareable reports

Use `--export-public <evidence-file> <new-report-file>` to create a sanitized local CSV, JSON, Markdown, HTML, or tab-separated text report. The matrix runner supports an explicit `-PublicReportPath`. The exporter keeps local evidence intact, projects an allowlisted schema, replaces designated certificate and key-container identifiers with report-scoped aliases, and blocks unsafe output. Created reports stay local until you explicitly share them.

See the [privacy model](PRIVACY.md) for supported input schemas, guarantees, and limitations, and the [roadmap](ROADMAP.md) for planned coverage. Run the synthetic tests after a release build with `pwsh -NoProfile -File ./tests/Test-Privacy.ps1`.

## Supported and tested environments

The portable packages target Windows x64 and .NET 10. The framework-dependent package uses the installed x64 runtime. Phase III acceptance exercised Windows 11 build 26300.10075 with OpenSSL 3.5.3, both portable package types and the native-only configuration. GitHub Actions also exercises native Windows scenarios. Availability can vary with Windows build, configuration, provider and peer.

## Known limitations

- Interoperability requires corroborated evidence for the tested profile. A verified CNG operation or hybrid key establishment does not establish ML-DSA certificate authentication in Schannel.
- Some Schannel ML-DSA profiles have returned algorithm mismatch. Results are scoped to the tested environment and are not attributed to a vendor defect.
- The AES-128 evidence discrepancy QNT-023 remains unresolved. Incomplete evidence is reported as inconclusive.
- The first public technical preview, QUANTICO 1.1.0-preview.1, is available. Real-world Windows compatibility and interoperability evaluation is ongoing. Phase IV operational hardening and stable release preparation remain planned.

## Project documentation and contributions

- [Desktop guide](docs/Desktop.md) and [portable quick start](docs/Portable.md)
- [CLI acceptance](docs/CLI-Acceptance.md) and [shared assessment engine](docs/Shared-Assessment-Engine.md)
- [Screenshot gallery](docs/Screenshots.md) and [roadmap](ROADMAP.md)
- [Privacy](PRIVACY.md), [security](SECURITY.md), and [contributing](CONTRIBUTING.md)

## Authorship and licence

QUANTICO is developed and maintained by Iteração – Sistemas e Soluções Informáticas, Lda.

Original author: Rui Ferreira.

Copyright © 2026 Iteração – Sistemas e Soluções Informáticas, Lda.

Licensed under the [MIT License](LICENSE). See [third-party notices](THIRD-PARTY-NOTICES.md) for bundled components and optional dependencies.
