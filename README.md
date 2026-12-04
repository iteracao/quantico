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

## Current implementation

`QuantumDiagnostics` is a Windows console application written in C# for .NET 10 LTS.

- Lists and selects certificates from `LocalMachine\My`, opened read-only. Reports certificate metadata, extensions, and private-key association.
- Probes certificate key acquisition, CNG signing and verification, and inbound Schannel credential acquisition through native Windows APIs.
- Runs a repeatable TLS 1.3-only listener on `127.0.0.1:9443` through `SslStream`, with timestamped native and managed error reporting.
- Includes a two-certificate ML-DSA handshake script and a 24-case OpenSSL interoperability matrix with ClientHello decoding and Schannel event correlation.

The current implementation focuses on Windows Schannel and local laboratory certificates. See the [ML-DSA-65 investigation](docs/Schannel-MLDSA.md) for measured results and the [draft Microsoft issue](Microsoft-Schannel-MLDSA-Issue.md) for a reproduction.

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
