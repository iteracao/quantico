# Schannel rejects TLS 1.3 ML-DSA-65 server authentication on Windows 11 26H2 build 26300.10075

**Request to Microsoft.** Please confirm the supported Schannel configurations for TLS 1.3 server authentication using ML-DSA-65 on this build. If the scenario is supported, please investigate why the TLS handshake rejects both credentials after inbound credential acquisition succeeds.

## Environment

- Windows 11 Pro x64, version 26H2, build 26300.10075, KB5132057. The elevated servicing inventory confirms that KB5121794 (26H2 enablement) and KB5132056 (servicing stack) are installed.
- .NET 10.0.15, x64, and FireDaemon OpenSSL 3.5.3. All Schannel server probes used an elevated token.
- A TCP listener bound to 127.0.0.1:9443 calls `SslStream.AuthenticateAsServerAsync` with TLS 1.3 only, session resumption disabled, and one explicitly selected certificate from LocalMachine\My. IIS and HTTP.sys are outside the reproduction path.
- The effective Schannel suite list includes TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384. The configured groups include X25519, secp256r1, secp384r1, and X25519MLKEM768. The Windows FIPS Algorithm Policy value was 0.

| System32 file | Reported product version | Active WinSxS component revision from hard link |
| --- | --- | --- |
| schannel.dll | 10.0.26100.1 | 10.0.26100.10068 |
| ncryptsslp.dll | 10.0.26100.10068 | 10.0.26100.10068 |
| ncrypt.dll | 10.0.26100.1591 | 10.0.26100.10068 |
| ncryptprov.dll | 10.0.26100.9949 | 10.0.26100.10068 |
| bcryptprimitives.dll | 10.0.26100.10068 | 10.0.26100.10068 |
| crypt32.dll | 10.0.26100.9949 | 10.0.26100.10068 |
| symcryptk.dll | 103.12.0.146393421-Official-ge_current | 10.0.26100.8737 |

Matching WinSxS manifests exist for the active components. The file product versions and component revisions are separate observations. DISM listed 137 optional features and 424 capabilities, with no names matching Schannel, ML-DSA, PQC, or post-quantum.

## Reproduction

Use an elevated PowerShell. Build the attached QuantumDiagnostics source and list the installed certificates:

~~~powershell
# Run from the repository root.
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
dotnet build -c Release
$app = '.\bin\Release\net10.0\QuantumDiagnostics.dll'
dotnet $app --list
~~~

Select a self-signed `CN=localhost` leaf in LocalMachine\My with an accessible ML-DSA-65 machine key in Microsoft Software Key Storage Provider, a `localhost` DNS SAN, Digital Signature key usage, and Server Authentication EKU. The reproduction used a Windows-generated certificate and an independently OpenSSL-generated certificate imported as PFX. The OpenSSL leaf also has critical CA=false. The supplied certificate commands use placeholders for the local thumbprints.

~~~powershell
dotnet $app --native --thumbprint $mldsaThumbprint
dotnet $app --thumbprint $mldsaThumbprint
~~~

While the listener is running, execute the handshake from a second shell:

~~~powershell
$openssl = (Get-Command openssl.exe -CommandType Application | Select-Object -First 1).Source
'' | & $openssl s_client -connect 127.0.0.1:9443 -servername localhost -tls1_3 -groups X25519 -ciphersuites TLS_AES_128_GCM_SHA256 -sigalgs mldsa65 -brief -msg -state
~~~

Repeat with the other ML-DSA certificate. For the control, stop the ML-DSA listener, start the listener with a self-signed localhost RSA certificate thumbprint, and substitute `rsa_pss_rsae_sha256` for `mldsa65` in the OpenSSL command. The full matrix script accepts all three lab thumbprints.

## Expected and observed

If this platform and credential profile support TLS 1.3 ML-DSA-65 server authentication, OpenSSL should reach ServerHello and authenticate the server with CertificateVerify scheme `mldsa65` (`0x0905`).

Both ML-DSA credentials pass silent machine-key open, `CryptAcquireCertificatePrivateKey`, CNG signing and verification, and inbound `AcquireCredentialsHandleW` with modern `SCH_CREDENTIALS` under system defaults and TLS 1.3 only. Both fail the network handshake before ServerHello. Schannel returns `SEC_E_ALGORITHM_MISMATCH` (`0x80090331`) and logs event 36874. OpenSSL receives fatal alert 70 (`protocol_version`). RSA passed all eight combinations. ML-DSA-65 failed all sixteen combinations across four groups, two cipher suites, and both certificate sources.

The OpenSSL ClientHellos offer IANA `0x0905` for ML-DSA-65 and omit `signature_algorithms_cert`. A separate default Schannel ClientHello emitted by built-in curl under TLS 1.3 includes both tested cipher suites and all four tested groups but advertises no ML-DSA signature schemes. That capture describes local client advertisement.

A read-only Windows machine-context chain build with Server Authentication EKU and revocation checking disabled reports one chain element and `UntrustedRoot` for all three certificates. The RSA control sends its self-signed certificate and completes with an OpenSSL trust warning. Across all sixteen ML-DSA traces, Schannel sends a fatal alert before presenting any certificate, which excludes OpenSSL peer certificate trust as the observed trigger. An ML-DSA-specific server-side chain or credential eligibility condition remains untested with a CA-issued leaf.

## Questions for Schannel engineering

1. Does Windows 11 Pro 26H2 build 26300.10075 support inbound ML-DSA-65 TLS 1.3 for private PKI or self-signed leaf certificates? What build, servicing prerequisite, or supported deployment configuration defines that support?
2. Is the signature scheme gated by a staged rollout, SKU, application or SSPI option, trust policy, CA/root requirements, or another eligibility check? Is `0x0905` accepted on this build?
3. Should an eligible ML-DSA scheme appear in the default Schannel client ClientHello, or only under a documented configuration?
4. Is event 36874 plus alert 70 expected when a TLS 1.3 signature scheme is filtered out? Which supported diagnostic distinguishes signature filtering from certificate eligibility?

## Evidence available for attachment

- `Program.cs`, `NativeDiagnostics.cs`, `QuantumDiagnostics.csproj`, and `Test-TlsMatrix.ps1`
- `tls-servicing-inventory.log`
- `tls-matrix-*/matrix.csv`, the three native logs, the Schannel client ClientHello, and the per-case client, server, wire trace, and correlated Schannel event text

Review account names and machine identifiers in raw logs before submitting. Public certificate files are sufficient for inspecting certificate encoding. Private keys or PFX passwords are unnecessary for the report. Suggested submission channel is Microsoft Feedback Hub or Microsoft Support. [Feedback Hub instructions](https://support.microsoft.com/en-us/windows/apps/send-feedback-to-microsoft-with-the-feedback-hub-app)
