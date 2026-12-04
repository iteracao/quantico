# Windows Schannel ML-DSA-65 investigation

## Observed results

Tested on 2026-12-03 with Windows build **26300.10075**, .NET SDK **10.0.404**, .NET runtime **10.0.15**, and OpenSSL **3.5.3**. The release build completed with zero warnings and zero errors. All three certificates loaded with a private-key association.

| Probe under the desktop account | Result |
| --- | --- |
| RSA, TLS 1.3 | Succeeded twice on the same listener. Both sides reported `TLS_AES_256_GCM_SHA384` (`0x1302`). OpenSSL reported `X25519MLKEM768` and `rsa_pss_rsae_sha256`, with certificate-chain verification warnings. |
| RSA, TLS 1.2 only | Rejected between the two successful TLS 1.3 connections. Schannel returned `SEC_E_ALGORITHM_MISMATCH` (`0x80090331`). |
| Windows-generated ML-DSA-65, TLS 1.3 | Failed. Schannel returned `SEC_E_UNKNOWN_CREDENTIALS` (`0x8009030D`). |
| OpenSSL-generated ML-DSA-65, TLS 1.3 | Failed with the same `SEC_E_UNKNOWN_CREDENTIALS` (`0x8009030D`). |

Each failed desktop-account probe logged a managed `AuthenticationException` (`0x80131501`) wrapping a `Win32Exception` (`0x80004005`). The native error is in `NativeErrorCode`. OpenSSL reported an unexpected EOF on each failed probe.

Initial runs under the sandbox account returned `SEC_E_NO_CREDENTIALS` (`0x8009030E`) during credential acquisition for all three certificates, including RSA. The desktop-account run established the working RSA baseline and showed that both ML-DSA credentials fail in the direct Schannel path with a different status from the previously reported IIS `0x80090331`. The two native errors alone do not identify the underlying limitation.


API references: [SslStream](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslstream?view=net-10.0) and [SslServerAuthenticationOptions](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslserverauthenticationoptions?view=net-10.0).

## Native credential and private-key diagnostics

Run this mode from PowerShell under the same Windows account used for the TLS listener. It performs local API probes and exits without opening port 9443.


The probe calls inbound `AcquireCredentialsHandleW` with `SCH_CREDENTIALS` first using system defaults and then restricting protocols to TLS 1.3. It reads `CERT_KEY_PROV_INFO` and attempts to open named CNG containers in machine and current-user scope. It then uses silent, CNG-only `CryptAcquireCertificatePrivateKey` with key comparison and healing disabled. When a key is available it reads its type, usage, export, and UI policy, signs and verifies a fixed local message, then checks that altered input is rejected. RSA uses SHA-256 with PSS and ML-DSA-65 uses pure message signing. Verification uses the acquired key handle. The probe exits 0 when both SSPI acquisitions and the signing checks pass, and 1 otherwise.

### Native results on 2026-12-03

All three ran as the same non-elevated desktop account on Windows 11 26H2 build 26300.10075.

| Check | RSA control | Windows ML-DSA-65 | OpenSSL ML-DSA-65 |
| --- | --- | --- | --- |
| Certificate provider metadata | Microsoft RSA SChannel Cryptographic Provider, machine scope | Microsoft Software Key Storage Provider, machine scope | Microsoft Software Key Storage Provider, machine scope |
| Inbound SSPI, defaults and TLS 1.3 only | Both succeeded | Both returned `0x8009030D` | Both returned `0x8009030D` |
| Named CNG container | Legacy provider metadata | Provider opened. Machine and user key opens returned `0x80090016` | Same as Windows ML-DSA-65 |
| Silent certificate private-key acquisition | Succeeded with a CNG handle | `NTE_BAD_KEYSET` (`0x80090016`) | `NTE_BAD_KEYSET` (`0x80090016`) |
| Native signing and verification | Passed. Tampered input returned `NTE_BAD_SIGNATURE` (`0x80090006`). UI policy flags were zero. | Blocked at key acquisition | Blocked at key acquisition |

`certutil -silent -store My <thumbprint>` independently reported a missing stored keyset for both ML-DSA certificates. Machine-scope enumeration by the software KSP did not show either named container under the tested identity. That establishes failure to open the existing keys in this context. It leaves open whether the containers are missing, inaccessible to this token, or unavailable for another provider or key-persistence reason. The key UI and usage policy could not be read for either ML-DSA certificate.

The imported certificate already has machine-scope CNG provider metadata. The PFX password protects the import file and is used at import time. For SSPI to use a persisted certificate, the linked key still has to exist in the correct scope and be usable by the process. There is no password parameter in this Schannel credential call. The same key-open failure on the Windows-generated certificate makes PFX import an incomplete explanation for the pair. [PFXImportCertStore](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-pfximportcertstore)

The current Schannel group list starts with `x25519_mlkem768`, consistent with the earlier RSA handshake. Microsoft documents ML-KEM group configuration separately from TLS certificate signatures. Its protocol change summary and SDK describe ML-DSA TLS signature support, but the reviewed public material did not identify a documented ML-DSA activation switch or an ML-DSA-specific known issue for KB5132057. A failed key open prevents these credentials from testing whether this installation can negotiate ML-DSA with a usable private key. [Supported TLS groups](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later) · [Windows protocol changes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-WINPROTLP/e168a474-7de2-421c-b460-91adf87692a3) · [SDK release notes](https://learn.microsoft.com/en-us/windows/apps/windows-sdk/release-notes) · [KB5132057](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/11/kb5132057-windows-11-25h2-26h2-update)

The Schannel System log recorded events 36867 and 36868 for the RSA credential. CAPI2 Operational, CNG Analytic, and Schannel Perf were disabled. The enabled NCrypt Operational channel returned no events in the sampled window. Installed module versions were `schannel.dll` 10.0.26100.1, `ncrypt.dll` 10.0.26100.1591, `ncryptprov.dll` 10.0.26100.9949, and `bcryptprimitives.dll` 10.0.26100.10068. The checked System32 path did not contain a standalone `symcrypt.dll`. These file observations do not establish which algorithms the running Schannel provider can use.

The next discriminating test is to run the same read-only probes under the elevated or original key-creation identity. A successful key open there would establish an identity-dependent difference. If the key remains unavailable, determining whether the original container still exists or restoring the certificate and matching private key from its original source requires access to the key-creation context or backup. No key permissions, certificates, registry settings, or logging configuration were changed in this follow-up.

### Administrator-session comparison

An initial desktop run at 23:43 on 2026-12-03 repeated the desktop results. RSA passed inbound Schannel acquisition, private-key acquisition, signing, and verification. Both ML-DSA certificates returned `0x8009030D` from inbound Schannel with either protocol configuration and `0x80090016` from silent certificate key acquisition and direct named-key opens in both scopes. The transcript identifies the account but does not print the token elevation state. The earlier administrator `certutil` signature successes were reported separately. A same-session comparison of ordinary and silent `certutil` against the exact thumbprints would help distinguish an interaction requirement from differences in key lookup or session context. No new handshake was run because the native ML-DSA key acquisition still failed.

### Confirmed administrator certutil results

A separate run confirmed an administrator token and supplied results for both exact ML-DSA-65 thumbprints. Ordinary and silent certutil signing passed in all four cases, and both keys had persisted unique container names through the Microsoft Software Key Storage Provider. This establishes that these keys exist and can sign silently in that elevated certutil context. The earlier QuantumDiagnostics transcript did not record its token status. Native mode now reports AdministratorToken so the two executable paths can be compared from the same verified shell. If Schannel still returns 0x8009030D with a usable key, capture the same-token TLS result to determine whether the difference persists through SslStream.

### Verified elevated QuantumDiagnostics result

At 23:45 on 2026-12-03, both ML-DSA-65 probes logged `AdministratorToken=True`. Both opened the machine-scope key silently, acquired the certificate's private key, generated a 3309-byte signature, verified it, and rejected tampered input. Both also acquired inbound Schannel credentials with system defaults and with TLS 1.3 only. Current-user lookups returned `0x80090016` for both, consistent with machine-scope storage. The Windows-generated key reported UI policy flags zero. The imported key reported no UI policy property and signed silently. This establishes that the local credential-acquisition failure depends on the token used. The elevated transcript contains no TLS handshake, so end-to-end signature-scheme negotiation remains pending.

### Elevated TLS 1.3 handshake results

At 23:47 on 2026-12-03, the administrator-run `Test-MldsaTls.ps1` tested both ML-DSA-65 certificates with OpenSSL restricted to TLS 1.3, `X25519MLKEM768`, `TLS_AES_256_GCM_SHA384`, and `mldsa65`. Both listeners accepted the TCP connection and failed the TLS handshake. The server logs show `SEC_E_ALGORITHM_MISMATCH` (`0x80090331`) from `SslStream` authentication, and OpenSSL received alert 70 (`protocol_version`) and exited 1 in both runs. The client explicitly offered TLS 1.3. The alert does not establish that the TLS version itself was the cause. The earlier confirmed elevated native run succeeded at private-key and Schannel credential acquisition. These results identify a separate failure during handshake negotiation and reproduce the previously reported IIS status without IIS or HTTP.sys.

The raw client and server logs are in `the local handshake output directory`. These two probes fix the group, cipher, and signature scheme together. They do not establish which handshake constraint triggered the error.

The Schannel System log recorded events 36867 and 36868 for each ML-DSA server credential, followed by 36874. Event 36874 explicitly identifies the request as TLS 1.3 and reports no common cipher suite. The earlier RSA control negotiated the same AES-256-GCM suite and hybrid group. The event describes the failed ML-DSA combination; it does not identify which compatibility check removed it from consideration.

## Elevated 24-case interoperability matrix

Executed on 2026-12-03 under an administrator token, with QuantumDiagnostics on Windows 11 26H2 build 26300.10075 and FireDaemon OpenSSL 3.5.3. All server processes ran elevated. Each case used a fresh loopback server and explicitly selected the certificate by thumbprint. The elevated native checks passed for all three certificates.


The observed run is in `the local matrix output directory`. Its `matrix.csv` records all 24 cases, decoded ClientHello fields, native results, and matched System events. Per-case logs contain the complete OpenSSL message trace, client and server output, and events. Events were re-correlated after the run by caller PID and time because some fell outside the initial collection window and one PID was reused during the run. The initial PowerShell run did not retain the OpenSSL process exit code in the CSV. Client diagnostics and server logs establish the outcomes below.

| Group (wire ID) | TLS 1.3 cipher suite (wire ID) | RSA | Windows ML-DSA-65 | OpenSSL ML-DSA-65 |
| --- | --- | --- | --- | --- |
| X25519 (0x001D) | TLS_AES_128_GCM_SHA256 (0x1301) | Pass | 0x80090331 | 0x80090331 |
| X25519 (0x001D) | TLS_AES_256_GCM_SHA384 (0x1302) | Pass | 0x80090331 | 0x80090331 |
| secp256r1 (0x0017) | TLS_AES_128_GCM_SHA256 (0x1301) | Pass | 0x80090331 | 0x80090331 |
| secp256r1 (0x0017) | TLS_AES_256_GCM_SHA384 (0x1302) | Pass | 0x80090331 | 0x80090331 |
| secp384r1 (0x0018) | TLS_AES_128_GCM_SHA256 (0x1301) | Pass | 0x80090331 | 0x80090331 |
| secp384r1 (0x0018) | TLS_AES_256_GCM_SHA384 (0x1302) | Pass | 0x80090331 | 0x80090331 |
| X25519MLKEM768 (0x11EC) | TLS_AES_128_GCM_SHA256 (0x1301) | Pass | 0x80090331 | 0x80090331 |
| X25519MLKEM768 (0x11EC) | TLS_AES_256_GCM_SHA384 (0x1302) | Pass | 0x80090331 | 0x80090331 |

Each OpenSSL ClientHello contained exactly the configured group and cipher suite. The eight RSA ClientHellos offered `rsa_pss_rsae_sha256` (`0x0804`) and all sixteen ML-DSA ClientHellos offered `mldsa65` (`0x0905`). Extension 50, `signature_algorithms_cert`, was absent in all 24 cases. TLS 1.3 uses the `signature_algorithms` list for certificate signatures when the separate extension is absent, subject to the certificate-chain rules. OpenSSL's code point agrees with the IANA registry and the IETF ML-DSA specification. [IANA TLS parameters](https://www.iana.org/assignments/tls-parameters) · [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.3) · [ML-DSA TLS specification](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-06)

Every case had a correlated credential-creation event 36867. Every ML-DSA case also had failure event 36874 identifying a TLS 1.3 request with no common cipher suite. The app returned `SEC_E_ALGORITHM_MISMATCH` and the OpenSSL alert was `protocol_version` (70). Both suites appear in the effective Schannel list and worked on every RSA path. These results rule out the tested group and cipher combinations as a general problem and reproduce the ML-DSA failure for both certificate sources.

A separate built-in curl/Schannel TLS 1.3 ClientHello was captured with a passive loopback byte collector. It advertised both tested cipher suites and all four tested groups. Its signature list was `0x0804,0x0805,0x0806,0x0401,0x0501,0x0403,0x0503,0x0601,0x0603` and extension 50 was absent. It advertised no ML-DSA code point, including `0x0905`. This directly observes the default client advertisement on this installation. It does not expose the server's accepted scheme table or establish that a different ML-DSA identifier exists. Microsoft's protocol change notes document ML-DSA support and specifically mention Windows Server 2025 in the later entry. They do not establish the active feature or policy state of this Windows 11 host. [Microsoft protocol change notes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-WINPROTLP/e168a474-7de2-421c-b460-91adf87692a3)

The evidence isolates the failure to the ML-DSA authentication path during Schannel handshake negotiation. Both machine keys and native credential handles were usable, and the same result occurred with two explicitly selected certificates. An internal scheme filter, feature availability, policy, or a later server certificate eligibility check remains possible. The captures supply no evidence that OpenSSL sent an incorrect scheme identifier. No registry settings, certificate permissions, or IIS configuration were changed.

## Feature availability, servicing, and trust investigation

The elevated servicing inventory confirms Windows 11 Pro 26H2 build 26300.10075 with KB5132057, servicing stack KB5132056, and the KB5121794 26H2 enablement package installed. The active Schannel and NCrypt SSL provider files are hard-linked to WinSxS components at 10.0.26100.10068. The lower embedded Schannel product version 10.0.26100.1 does not identify a missing update. Windows 11 24H2, 25H2, and 26H2 share a common system core. See the local servicing inventory and [26H2 enablement documentation](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/09/kb5121794-feature-update-to-windows-11-version-26h2).

The read-only inventory found no named Schannel or PQC optional feature or capability. FIPS Algorithm Policy was disabled and both test suites were effective. KB5132057 describes staged rollout for named changes, with no published ML-DSA activation step. The Schannel registry reference and documented SSPI crypto settings expose protocol, group, cipher suite, or restriction controls. The reviewed documentation provides no supported switch for enabling the ML-DSA-65 TLS signature scheme on this build. The local Windows Kits Include directory was absent. The published Windows SDK notes identify `TlsSignatureAlgorithm_Mldsa` in `schannel.h`, which is an API identifier and does not establish runtime enablement. The Microsoft protocol change history records ML-DSA-44, -65, and -87 support and separately mentions Windows Server 2025. It does not resolve the runtime eligibility of this Windows 11 build. The detailed protocol download was unavailable during this review. [KB5132057](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/11/kb5132057-windows-11-25h2-26h2-update) · [Schannel registry reference](https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings) · [SSPI crypto settings](https://learn.microsoft.com/en-us/windows/win32/api/schannel/ns-schannel-crypto_settings) · [Windows SDK notes](https://learn.microsoft.com/en-us/windows/apps/windows-sdk/release-notes) · [Microsoft protocol change history](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-WINPROTLP/e168a474-7de2-421c-b460-91adf87692a3)

Microsoft documents limited PQC TLS pilot support on appropriately configured Windows 11 systems and names the July 2026 servicing baselines for 26H1 and 25H2. The pilot requires ML-DSA-87 roots and permits ML-DSA-65 in subordinate or leaf certificates. Those pilot requirements apply to pilot certificates. They do not establish that Schannel rejects a self-signed ML-DSA-65 leaf outside the pilot. A comparison in an isolated lab using a CA-issued ML-DSA-65 leaf on a Microsoft-confirmed platform is the most useful remaining trust test. The pilot is limited to approved CAs and controlled testing. [Microsoft pilot guidance](https://www.microsoft.com/en-us/security/blog/2026/10/08/post-quantum-authentication-why-organizations-should-start-testing-certificate-ecosystems-now/) · [Pilot requirements](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/PQC%20Pilot%20Program.md)

All three tested certificates produced a one-element chain with `UntrustedRoot` in a read-only machine-context chain build using the server-authentication EKU. The RSA control still completed with an OpenSSL verification warning. None of the 16 ML-DSA traces reached ServerHello or Certificate, excluding OpenSSL trust validation as the source of the observed failure. A later check of server-side certificate eligibility remains possible. No supported correction was identified for this exact host and profile. The [Microsoft issue report](../Microsoft-Schannel-MLDSA-Issue.md) contains reproduction commands, evidence, and questions for Schannel engineering. No flags, registry values, trust stores, security policies, certificate permissions, or IIS configuration were changed.
