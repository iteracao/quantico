# QUANTICO

**Post-Quantum Cryptography Diagnostics & Interoperability Toolkit**

QUANTICO is an open-source toolkit for post-quantum cryptography diagnostics, TLS interoperability testing, certificate validation, and cryptographic readiness assessment. It aims to measure what operating systems, providers, TLS implementations, and applications can do in practice.

| Readiness | Evidence |
| --- | --- |
| Available | A component or provider exposes the algorithm capability. |
| Registered | The platform or protocol recognizes its name, OID, or wire identifier. |
| Enabled | Effective configuration or an application advertisement permits its use. |
| Operational | A scoped operation, such as signing or credential acquisition, succeeds. |
| Interoperable | Independent implementations complete the protocol using the intended algorithm. |

Evidence is specific to the OS build, process identity, configuration, and peer. A working CNG signature test and a successful Schannel credential acquisition are distinct from a negotiated TLS signature scheme.

## Start here

On Windows x64, build the local framework-dependent distribution with `Build-Distribution.ps1`, extract it, and run `Quantico.exe` to open the menu. Install the [.NET 10 x64 runtime](https://dotnet.microsoft.com/download/dotnet/10.0) if it is missing. To run from source, build with the .NET 10 SDK and use `dotnet .\bin\Release\net10.0\QuantumDiagnostics.dll` in place of `Quantico.exe`.

~~~powershell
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

The default workspace is under the current user's local application data as `QUANTICO`. Pass `--data-dir DIRECTORY` to use another writable folder. Use the same identity and workspace for cleanup. Commands can run unattended. In a redirected session, no arguments prints help. `setup --yes` supplies explicit workspace consent.

### Prerequisites and recovery

Windows and a writable local folder are required for an automated assessment. IPv4 loopback and an available dynamically assigned port are required for TLS probes. Full interoperability requires OpenSSL 3.5 or later with the relevant schemes and groups. QUANTICO checks PATH, common installation directories, and Windows uninstall package metadata. Install or update OpenSSL from a trusted source, make it available on PATH, or pass `--openssl FILE`. Missing PQC capability is a result. Independent tests continue when OpenSSL or an individual algorithm is unavailable.

The assessment automatically prepares one-day localhost RSA, ECDSA P-256, and ML-DSA-44/65/87 laboratory identities. It tries ephemeral Windows CNG keys first and falls back to uniquely named temporary current-user keys when Schannel requires it. OpenSSL-generated keys are transferred to CNG in memory, with no PEM or PFX file. The assessment never adds certificates to a Windows store. A lease is flushed before a named key is created, and cleanup verifies ownership before deleting a key. Ctrl+C cancels the run. After an interrupted process, use `cleanup` to recover an abandoned lease.

When explicitly needed, `assess --full --machine-keys --yes` authorizes temporary CNG machine keys from an elevated process. It leaves the certificate stores untouched. Ordinary runs use the current user scope.

### Results and exit codes

The run writes local `assessment.html`, `assessment.json`, and `matrix.csv` under `local-evidence`. A separate sanitized HTML copy is saved under `public-reports` when the privacy checks pass. Neither copy is uploaded. Example findings include `RSA / Interoperable / PASS` and `ML-DSA-65 / Interoperable / INCOMPATIBLE / 0x80090331`.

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

Exit codes are `0` for successful execution without adverse findings, `1` for adverse findings or a blocked export, `2` for argument or authorization errors, `3` for an unmet mandatory prerequisite or unavailable workspace, and `130` for cancellation. Since the primary goal is a measured assessment, exit 1 can accompany a complete report.

### Package and test locally

~~~powershell
.\Build-Distribution.ps1
.\Build-Distribution.ps1 -SelfContained
dotnet build -c Release -warnaserror
dotnet run --project tests/AssessmentTests -c Release -p:TreatWarningsAsErrors=true
pwsh -NoProfile -File ./tests/Test-Privacy.ps1
pwsh -NoProfile -File ./tests/Test-Publication.ps1
~~~

The framework-dependent ZIP is smaller and uses the installed .NET 10 x64 runtime. The optional self-contained ZIP includes the runtime and requires NuGet access to restore the runtime packs during packaging. Both still depend on Windows Schannel and external OpenSSL for full interoperability. Builds remain local under `dist`. Set `DOTNET_GENERATE_ASPNET_CERTIFICATE=false` before first-time manual SDK builds to suppress unrelated SDK development certificate creation. The packaging script and CI set it automatically.

## Current implementation

`QuantumDiagnostics` is a Windows console application written in C# for .NET 10 LTS.

- Lists and selects certificates from `LocalMachine\My`, opened read-only. Reports certificate metadata, extensions, and private-key association.
- Probes certificate key acquisition, CNG signing and verification, and inbound Schannel credential acquisition through native Windows APIs.
- Runs a repeatable TLS 1.3-only listener on `127.0.0.1:9443` through `SslStream`, with timestamped native and managed error reporting.
- Includes a two-certificate ML-DSA handshake script and a 24-case OpenSSL interoperability matrix with ClientHello decoding and Schannel event correlation.

Assessment is verified on Windows 11 26H2 build 26300.10075 with OpenSSL 3.5.3. The 24-case regression matrix remains intact and full mode adds targeted certificate profiles for 38 TLS 1.3 cases, plus a TLS 1.2 control. SLH-DSA and composite ML-DSA currently have provider discovery and representative signing probes. The standard current-user path was validated. The optional elevated machine-key path has not been integration-tested. Schannel event correlation is best effort. Exhaustive variants, CA-issued trust controls, and other TLS stacks remain on the roadmap. See the [ML-DSA-65 investigation](docs/Schannel-MLDSA.md) for measured results and the [draft Microsoft issue](Microsoft-Schannel-MLDSA-Issue.md) for a reproduction.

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

## License

[MIT](LICENSE)
