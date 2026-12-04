#pragma warning disable SYSLIB5006 // Preview PQC APIs are probed on the installed Windows runtime.
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

[SupportedOSPlatform("windows")]
internal sealed class ReadinessEngine(Prerequisites checks, string manifest, bool machineKeys,
    OpenSslWorkerHost? workerHost, IProgress<AssessmentProgress>? progress)
{
    internal List<Finding> Findings => checks.Findings;
    private static readonly string[] Algorithms = ["RSA", "ECDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
    private readonly List<(int Index, DateTimeOffset Start, DateTimeOffset End)> tlsWindows = [];
    private static readonly (string Name, string Oid)[] Oids =
    [
        ("RSA", "1.2.840.113549.1.1.1"), ("ECDSA", "1.2.840.10045.2.1"),
        ("ML-DSA-44", "2.16.840.1.101.3.4.3.17"), ("ML-DSA-65", "2.16.840.1.101.3.4.3.18"),
        ("ML-DSA-87", "2.16.840.1.101.3.4.3.19"), ("ML-KEM-512", "2.16.840.1.101.3.4.4.1"),
        ("ML-KEM-768", "2.16.840.1.101.3.4.4.2"), ("ML-KEM-1024", "2.16.840.1.101.3.4.4.3")
    ];

    internal void Discover()
    {
        foreach (var (name, oid) in Oids)
        {
            nint ascii = Marshal.StringToHGlobalAnsi(oid);
            try
            {
                bool registered = CryptFindOIDInfo(1, ascii, 0) != 0;
                Findings.Add(new("OidRegistration", registered ? Verdict.PASS : Verdict.INCONCLUSIVE,
                    registered ? "Crypt32 registered the object identifier." : "Crypt32 lookup did not expose this identifier.",
                    name, "Registered", "Windows", Oid: oid));
            }
            finally
            {
                Marshal.FreeHGlobal(ascii);
            }
        }

        AddCapability("ML-DSA", MLDsa.IsSupported);
        AddCapability("ML-KEM", MLKem.IsSupported);
        AddCapability("SLH-DSA", SlhDsa.IsSupported);
        AddCapability("Composite-ML-DSA", CompositeMLDsa.IsSupported);
        foreach (var variant in typeof(SlhDsaAlgorithm).GetProperties(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Where(item => item.PropertyType == typeof(SlhDsaAlgorithm)).OrderBy(item => item.Name, StringComparer.Ordinal))
            Findings.Add(new("Capability", SlhDsa.IsSupported ? Verdict.INCONCLUSIVE : Verdict.NOT_SUPPORTED,
                "The variant is known to the managed API. The family support check does not establish per-variant operation.",
                "SLH-DSA", "Available", "Windows", Variant: variant.Name));
        foreach (var variant in typeof(CompositeMLDsaAlgorithm).GetProperties(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Where(item => item.PropertyType == typeof(CompositeMLDsaAlgorithm)).OrderBy(item => item.Name, StringComparer.Ordinal))
        {
            bool available = CompositeMLDsa.IsAlgorithmSupported((CompositeMLDsaAlgorithm)variant.GetValue(null)!);
            Findings.Add(new("Capability", available ? Verdict.PASS : Verdict.NOT_SUPPORTED,
                "Managed Windows runtime variant support query.", "Composite-ML-DSA", "Available", "Windows", Variant: variant.Name));
        }
    }

    private void AddCapability(string algorithm, bool supported) =>
        Findings.Add(new("Capability", supported ? Verdict.PASS : Verdict.NOT_SUPPORTED,
            supported ? "The .NET Windows API reports this algorithm family available."
                      : "The .NET Windows API reports this algorithm family unsupported.",
            algorithm, "Available", "Windows"));

    internal async Task RunFull(bool allowLabKeys, CancellationToken token)
    {
        int reported = Findings.Count;

        foreach (var (name, algorithm) in new[]
        {
            ("ML-KEM-512", MLKemAlgorithm.MLKem512), ("ML-KEM-768", MLKemAlgorithm.MLKem768),
            ("ML-KEM-1024", MLKemAlgorithm.MLKem1024)
        })
        {
            token.ThrowIfCancellationRequested();
            Operation("KemRoundTrip", name, "Windows", () =>
            {
                using var key = MLKem.GenerateKey(algorithm);
                key.Encapsulate(out var ciphertext, out var expected);
                try
                {
                    byte[] actual = key.Decapsulate(ciphertext);
                    try { return CryptographicOperations.FixedTimeEquals(expected, actual); }
                    finally { CryptographicOperations.ZeroMemory(actual); }
                }
                finally { CryptographicOperations.ZeroMemory(expected); }
            });
        }

        Operation("Signature", "SLH-DSA", "Windows", () =>
        {
            using var key = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
            var (original, changed) = Messages();
            byte[] signature = key.SignData(original);
            return key.VerifyData(original, signature) && !key.VerifyData(changed, signature);
        });
        Operation("Signature", "Composite-ML-DSA", "Windows", () =>
        {
            using var key = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa44WithECDsaP256);
            var (original, changed) = Messages();
            byte[] signature = key.SignData(original);
            return key.VerifyData(original, signature) && !key.VerifyData(changed, signature);
        });

        if (checks.Loopback)
        {
            var offer = await AssessmentTls.CaptureSchannelOffer(token);
            Findings.Add(new("ClientHello", offer is null ? Verdict.INCONCLUSIVE : Verdict.PASS,
                offer is null ? "Default Schannel TLS 1.3 ClientHello could not be captured."
                    : "Default Schannel TLS 1.3 client advertisement, separate from server eligibility.",
                Level: "Enabled", Origin: "Windows", ClientHelloCipherSuites: offer?.Suites,
                SupportedGroups: offer?.Groups, SignatureAlgorithms: offer?.Schemes,
                SignatureAlgorithmsCert: offer?.CertificateSchemes, AdvertisedProtocols: offer?.Protocols,
                TlsClient: "Schannel"));
        }

        ReportProbeFindings(ref reported);
        if (!allowLabKeys)
        {
            Findings.Add(new("Certificate", checks.OpenSslEnabled ? Verdict.PREREQUISITE_MISSING : Verdict.SKIPPED,
                "Laboratory certificates require a writable workspace and the requested key scope.",
                Level: "Operational"));
            return;
        }

        int profile = 0;
        foreach (var origin in new[] { "Windows", "OpenSSL" })
            foreach (var algorithm in Algorithms)
            {
                token.ThrowIfCancellationRequested();
                progress?.Report(new(AssessmentStage.Probes, AssessmentProgressKind.CertificateProfile,
                    Algorithm: algorithm, Origin: origin, Index: profile + 1, Total: 2 * Algorithms.Length));
                profile++;
                await RunCertificate(origin, algorithm, token);
                ReportProbeFindings(ref reported);
            }

        await CorrelateEvents(token);
        await RunPositiveControls(token);
        ReportProbeFindings(ref reported);
    }

    private void ReportProbeFindings(ref int reported)
    {
        if (progress is null)
            return;
        for (; reported < Findings.Count; reported++)
            progress.Report(new(AssessmentStage.Probes, AssessmentProgressKind.Finding, Findings[reported]));
    }

    private async Task RunCertificate(string origin, string algorithm, CancellationToken token)
    {
        bool openSsl = origin == "OpenSSL";
        if (openSsl && !checks.OpenSsl.Compatible)
        {
            Findings.Add(new("Certificate", checks.OpenSslEnabled ? Verdict.PREREQUISITE_MISSING : Verdict.SKIPPED,
                checks.OpenSslEnabled
                    ? "Install or specify OpenSSL 3.5 or later for independent certificate generation."
                    : "OpenSSL certificate generation skipped (native only).",
                algorithm, "Operational", origin));
            return;
        }

        string stage = "KeyGeneration";
        LabKeyLease? lease = null;
        try
        {
            int fallbackIndex = Findings.Count;
            using var ephemeral = !openSsl && !machineKeys ? TryEphemeral(algorithm) : null;
            bool attemptedFallback = ephemeral is null && Findings.Count > fallbackIndex;
            if (ephemeral is null)
                lease = new LabKeyLease(manifest, machineKeys);
            if (openSsl)
                stage = "CertificateImport";
            using var key = openSsl || ephemeral is not null ? null : lease!.Create(algorithm);
            if (!openSsl)
            {
                Findings.Add(new("KeyGeneration", Verdict.PASS, ephemeral is null
                    ? "Generated a non-exportable temporary CNG key."
                    : "Generated an ephemeral CNG key accepted by Schannel.",
                    algorithm, "Operational", origin));
                stage = "Certificate";
            }
            using var persisted = ephemeral is not null ? null : openSsl
                ? await LabCertificates.CreateOpenSsl(checks.OpenSsl.Path!, algorithm, lease!, token)
                : LabCertificates.CreateWindows(key!, algorithm, lease!.Name);
            var certificate = ephemeral ?? persisted!;
            Findings.Add(new(stage, Verdict.PASS, "Created an in-memory localhost certificate with its associated key.",
                algorithm, "Operational", origin, Oid: certificate.PublicKey.Oid.Value));

            Operation("Signature", algorithm, origin, () => CheckSignature(certificate, algorithm));
            CheckTrust(certificate, algorithm, origin, laboratory: true);
            CheckTrust(certificate, algorithm, origin, laboratory: false);
            int privateKey = NativeDiagnostics.AcquirePrivateKey(certificate);
            int credential = NativeDiagnostics.AcquireServerCredential(certificate);
            AddNative("PrivateKey", privateKey, algorithm, origin);
            AddNative("SchannelCredential", credential, algorithm, origin);
            if (attemptedFallback && privateKey == 0 && credential == 0)
                Findings[fallbackIndex] = Findings[fallbackIndex] with { Recovery = "Recovered" };

            if (!openSsl && algorithm == "RSA" && checks.Loopback && checks.OpenSsl.Compatible && credential == 0)
                Findings.Add(await AssessmentTls.Test(checks.OpenSsl.Path!, certificate, algorithm, origin,
                    "X25519", "", "rsa_pss_rsae_sha256", token, tls12: true));

            var scheme = algorithm switch
            {
                "RSA" => "rsa_pss_rsae_sha256",
                "ECDSA" => "ecdsa_secp256r1_sha256",
                _ => "mldsa" + algorithm[7..]
            };
            bool baseline = origin == "Windows" && algorithm == "RSA" || algorithm is "ML-DSA-65" or "ECDSA";
            var groups = baseline ? AssessmentTls.Groups : ["X25519", "X25519MLKEM768"];
            var suites = baseline ? AssessmentTls.Suites : ["TLS_AES_256_GCM_SHA384"];
            foreach (var group in groups)
                foreach (var suite in suites)
                {
                    token.ThrowIfCancellationRequested();
                    if (!checks.Loopback || !checks.OpenSsl.Compatible || privateKey != 0 || credential != 0)
                    {
                        Findings.Add(new("TlsHandshake", checks.OpenSslEnabled ? Verdict.PREREQUISITE_MISSING : Verdict.SKIPPED,
                            checks.OpenSslEnabled
                                ? "TLS requires a usable key and credential, IPv4 loopback, and a compatible OpenSSL peer."
                                : "OpenSSL peer handshake skipped (native only).",
                            algorithm, "Interoperable", origin, group, suite, Protocol: "TLS 1.3", RequestedSignature: scheme,
                            Provider: "Windows CNG", TlsClient: "OpenSSL", TlsServer: "Schannel"));
                        continue;
                    }
                    if (!Advertised(checks.OpenSsl.Groups, group) || !Advertised(checks.OpenSsl.Schemes, scheme) ||
                        !Advertised(checks.OpenSsl.Suites, suite))
                    {
                        Findings.Add(new("TlsHandshake", Verdict.NOT_SUPPORTED,
                            "The selected OpenSSL provider does not list the requested group, scheme, or cipher suite.",
                            algorithm, "Interoperable", origin, group, suite, Protocol: "TLS 1.3", RequestedSignature: scheme,
                            Provider: "Windows CNG", TlsClient: "OpenSSL", TlsServer: "Schannel"));
                        continue;
                    }

                    DateTimeOffset started = DateTimeOffset.UtcNow;
                    var result = await AssessmentTls.Test(checks.OpenSsl.Path!, certificate, algorithm, origin, group, suite, scheme, token);
                    if (result.Status == Verdict.INCONCLUSIVE && result.NativeError is "0x00002745" or "0x00002746")
                    {
                        var retry = await AssessmentTls.Test(checks.OpenSsl.Path!, certificate, algorithm, origin, group, suite, scheme, token);
                        Findings.Add(result with { Test = "TlsRetry", Recovery = retry.Status == Verdict.PASS ? "Recovered" : "Unresolved" });
                        result = retry with { Detail = "Retried after a connection reset. " + retry.Detail };
                    }
                    tlsWindows.Add((Findings.Count, started, DateTimeOffset.UtcNow));
                    Findings.Add(result);
                    progress?.Report(new(AssessmentStage.Probes, AssessmentProgressKind.TlsCase, result));
                }
        }
        catch (Exception error) when (error is CryptographicException or NotSupportedException or IOException or
            UnauthorizedAccessException or ArgumentException)
        {
            Findings.Add(new(stage, AssessmentRules.ForException(error),
                error is UnauthorizedAccessException ? "The process cannot create or access its laboratory key."
                    : $"{error.GetType().Name} while preparing this laboratory identity. Independent tests continue.",
                algorithm, "Operational", origin, NativeError: AssessmentRules.ErrorCode(error)));
            Findings.Add(new("TlsHandshake", Verdict.SKIPPED, "The laboratory identity could not be prepared.",
                algorithm, "Interoperable", origin));
        }
        finally
        {
            if (lease is not null)
            {
                try
                {
                    lease.Dispose();
                    Findings.Add(new("Cleanup", Verdict.PASS, "Removed the owned CNG key and its lease.", algorithm, Origin: origin, Provider: "Windows CNG"));
                }
                catch (Exception error) when (error is IOException or CryptographicException or UnauthorizedAccessException)
                {
                    Findings.Add(new("Cleanup", AssessmentRules.ForException(error),
                        "A key lease remains. Run cleanup under the assessment account, elevated for machine keys.",
                        algorithm, Origin: origin, NativeError: AssessmentRules.ErrorCode(error), Provider: "Windows CNG", Recovery: "Unresolved"));
                }
            }
            else
                Findings.Add(new("Cleanup", Verdict.PASS, "No persisted laboratory key was allocated.", algorithm, Origin: origin, Provider: "Windows CNG"));
        }
    }

    private X509Certificate2? TryEphemeral(string algorithm)
    {
        X509Certificate2? certificate = null;
        bool usable = false;
        try
        {
            using var key = LabKeyLease.CreateEphemeral(algorithm);
            certificate = LabCertificates.CreateWindows(key, algorithm, "QUANTICO-" + Guid.NewGuid().ToString("N"));
            int status = NativeDiagnostics.AcquireServerCredential(certificate);
            if (status == 0)
                status = NativeDiagnostics.AcquirePrivateKey(certificate);
            usable = status == 0;
            Findings.Add(new("EphemeralCredential", usable ? Verdict.PASS : AssessmentRules.ForNative(status) switch
            {
                Verdict.FAIL => Verdict.INCONCLUSIVE,
                var result => result
            }, usable ? "Schannel accepted the ephemeral laboratory credential."
                : "Schannel did not acquire the ephemeral credential. Trying a lease-protected CNG key.",
                algorithm, "Operational", "Windows", NativeError: AssessmentRules.Hex(status), Recovery: usable ? null : "Unresolved"));
            return usable ? certificate : null;
        }
        catch (Exception error) when (error is CryptographicException or NotSupportedException or ArgumentException)
        {
            Findings.Add(new("EphemeralCredential", Verdict.INCONCLUSIVE,
                "The ephemeral certificate was not usable. Trying a lease-protected CNG key.",
                algorithm, "Operational", "Windows", NativeError: AssessmentRules.ErrorCode(error), Recovery: "Unresolved"));
            return null;
        }
        finally
        {
            if (!usable)
                certificate?.Dispose();
        }
    }

    private static bool Advertised(string[] list, string value) =>
        list.Length == 0 || list.Contains(value, StringComparer.OrdinalIgnoreCase);

    private void AddNative(string test, int status, string algorithm, string origin)
    {
        Findings.Add(new(test, AssessmentRules.ForNative(status), status == 0 ? "Native operation succeeded."
            : "Native operation rejected the laboratory credential. Check key scope, token, and provider support.",
            algorithm, "Operational", origin, NativeError: AssessmentRules.Hex(status), Provider: "Windows CNG"));
    }

    private void Operation(string test, string algorithm, string origin, Func<bool> execute)
    {
        try
        {
            bool success = execute();
            Findings.Add(new(test, success ? Verdict.PASS : Verdict.FAIL,
                success ? "Operation verified." : "The operation did not verify.", algorithm, "Operational", origin));
        }
        catch (Exception error) when (error is CryptographicException or NotSupportedException or ArgumentException)
        {
            Findings.Add(new(test, AssessmentRules.ForException(error), $"{error.GetType().Name} in this operation.",
                algorithm, "Operational", origin, NativeError: AssessmentRules.ErrorCode(error)));
        }
    }

    private static (byte[], byte[]) Messages() => ("QUANTICO laboratory probe"u8.ToArray(), "QUANTICO altered probe"u8.ToArray());

    private static bool CheckSignature(X509Certificate2 certificate, string algorithm)
    {
        var (original, changed) = Messages();
        switch (algorithm)
        {
            case "RSA":
                using (var signer = certificate.GetRSAPrivateKey()!)
                using (var verifier = certificate.GetRSAPublicKey()!)
                {
                    byte[] signature = signer.SignData(original, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                    return verifier.VerifyData(original, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
                        && !verifier.VerifyData(changed, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                }
            case "ECDSA":
                using (var signer = certificate.GetECDsaPrivateKey()!)
                using (var verifier = certificate.GetECDsaPublicKey()!)
                {
                    byte[] signature = signer.SignData(original, HashAlgorithmName.SHA256);
                    return verifier.VerifyData(original, signature, HashAlgorithmName.SHA256)
                        && !verifier.VerifyData(changed, signature, HashAlgorithmName.SHA256);
                }
            default:
                using (var signer = certificate.GetMLDsaPrivateKey()!)
                using (var verifier = certificate.GetMLDsaPublicKey()!)
                {
                    byte[] signature = signer.SignData(original);
                    return verifier.VerifyData(original, signature) && !verifier.VerifyData(changed, signature);
                }
        }
    }

    private void CheckTrust(X509Certificate2 certificate, string algorithm, string origin, bool laboratory)
    {
        using var chain = new X509Chain();
        if (laboratory)
        {
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(certificate);
        }
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        bool trusted = chain.Build(certificate);
        string detail = trusted ? "The offline chain policy accepted the generated leaf."
            : "Offline chain status: " + string.Join(", ", chain.ChainStatus.Select(status => status.Status));
        Findings.Add(new("CertificateTrust", trusted ? Verdict.PASS : laboratory ? Verdict.FAIL : Verdict.INCONCLUSIVE,
            detail, algorithm, "Operational", origin, Provider: "Windows CNG",
            TrustContext: laboratory ? "Lab custom anchor" : "Windows system offline",
            TrustResult: trusted ? "Trusted" : "Untrusted"));
    }

    private async Task RunPositiveControls(CancellationToken token)
    {
        if (!checks.Loopback || !checks.OpenSsl.Compatible)
        {
            Findings.Add(new("OpenSslControl", checks.OpenSslEnabled ? Verdict.PREREQUISITE_MISSING : Verdict.SKIPPED,
                checks.OpenSslEnabled
                    ? "This independent control requires IPv4 loopback and OpenSSL 3.5 or later."
                    : "OpenSSL positive controls skipped (native only).",
                Origin: "OpenSSL", TlsClient: "OpenSSL", TlsServer: "OpenSSL"));
            return;
        }

        if (workerHost is null)
        {
            Findings.Add(new("OpenSslControl", Verdict.PREREQUISITE_MISSING,
                "The host did not configure an isolated OpenSSL worker process.",
                Origin: "OpenSSL", TlsClient: "OpenSSL", TlsServer: "OpenSSL"));
            return;
        }

        string executable = checks.OpenSsl.Path!;
        foreach (var (algorithm, scheme) in new[]
        {
            ("RSA", "rsa_pss_rsae_sha256"), ("ECDSA", "ecdsa_secp256r1_sha256"), ("ML-DSA-65", "mldsa65")
        })
        {
            token.ThrowIfCancellationRequested();
            progress?.Report(new(AssessmentStage.Probes, AssessmentProgressKind.OpenSslControl, Algorithm: algorithm));
            foreach (var group in AssessmentTls.Groups)
                foreach (var suite in AssessmentTls.Suites)
                {
                    token.ThrowIfCancellationRequested();
                    if (!Advertised(checks.OpenSsl.Groups, group) || !Advertised(checks.OpenSsl.Schemes, scheme) ||
                        !Advertised(checks.OpenSsl.Suites, suite))
                    {
                        Findings.Add(new("TlsHandshake", Verdict.NOT_SUPPORTED, "The OpenSSL client did not advertise this capability.",
                            algorithm, "Interoperable", "OpenSSL", group, suite, Protocol: "TLS 1.3", RequestedSignature: scheme,
                            Provider: "OpenSSL", TlsClient: "OpenSSL", TlsServer: "OpenSSL"));
                        continue;
                    }
                    try
                    {
                        var result = await AssessmentTls.Run(executable, null, algorithm, "OpenSSL",
                            "OpenSSL", group, suite, scheme, token, workerVersion: checks.OpenSsl.Version, workerHost: workerHost);
                        Findings.Add(result);
                        progress?.Report(new(AssessmentStage.Probes, AssessmentProgressKind.TlsCase, result));
                    }
                    catch (TimeoutException)
                    {
                        var finding = new Finding("Cleanup", Verdict.FAIL, "OpenSSL worker termination could not be verified.",
                            algorithm, Origin: "OpenSSL", Group: group, CipherSuite: suite, Provider: "OpenSSL");
                        Findings.Add(finding);
                        progress?.Report(new(AssessmentStage.Probes, AssessmentProgressKind.TlsCase, finding));
                        token.ThrowIfCancellationRequested();
                    }
                }
        }
    }

    private async Task CorrelateEvents(CancellationToken token)
    {
        if (tlsWindows.Count == 0 || !File.Exists(Prerequisites.PowerShell))
            return;

        var start = tlsWindows[0].Start.UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture);
        string script = "$s=[datetime]::Parse('" + start + "');" +
            "Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Schannel';StartTime=$s} -ErrorAction SilentlyContinue|" +
            "ForEach-Object { if($_.Message -match 'PID:\\s*" + Environment.ProcessId +
            "\\b'){ '{0}|{1}' -f $_.TimeCreated.ToUniversalTime().Ticks,$_.Id } }";
        var events = await LocalProcess.Run(Prerequisites.PowerShell, ["-NoProfile", "-NonInteractive", "-Command", script], token);
        var recorded = new List<(long Timestamp, int Id)>();
        foreach (var line in events.Output.Split('\n'))
        {
            var parts = line.Trim().Split('|');
            if (parts.Length == 2 && long.TryParse(parts[0], out long ticks) && int.TryParse(parts[1], out int id))
                recorded.Add((ticks, id));
        }

        foreach (var (index, beginning, end) in tlsWindows)
        {
            var ids = recorded.Where(item => item.Timestamp >= beginning.UtcTicks && item.Timestamp <= end.UtcTicks)
                .Select(item => item.Id).Distinct().Order().ToArray();
            if (ids.Length > 0)
                Findings[index] = Findings[index] with { EventIds = string.Join(',', ids) };
        }
        Findings.Add(new("EventCorrelation", recorded.Count > 0 ? Verdict.PASS : Verdict.INCONCLUSIVE,
            "Schannel events were matched by caller process and test timestamp. Only event IDs are persisted."));
    }

    [DllImport("crypt32.dll")]
    private static extern nint CryptFindOIDInfo(int keyType, nint key, int group);
}
#pragma warning restore SYSLIB5006
