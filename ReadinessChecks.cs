using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32;

internal enum Verdict
{
    PASS, FAIL, NOT_SUPPORTED, NOT_ENABLED, PREREQUISITE_MISSING,
    ACCESS_DENIED, INCOMPATIBLE, SKIPPED, INCONCLUSIVE
}

internal sealed record Finding(string Test, Verdict Status, string Detail, string? Algorithm = null,
    string? Level = null, string? Origin = null, string? Group = null, string? CipherSuite = null,
    string? NativeError = null, string? Oid = null, string? Component = null, string? ComponentVersion = null,
    string? ClientHelloCipherSuites = null, string? SupportedGroups = null, string? SignatureAlgorithms = null,
    string? SignatureAlgorithmsCert = null, string? EventIds = null, string? PeerSignature = null, string? Protocol = null, string? Variant = null,
    string? RequestedSignature = null, string? AdvertisedProtocols = null,
    string? NegotiatedProtocol = null, string? NegotiatedCipherSuite = null,
    string? NegotiatedGroup = null, string? NegotiatedSignature = null,
    string? Provider = null, string? TlsClient = null, string? TlsServer = null,
    string? TrustContext = null, string? TrustResult = null, string? Recovery = null,
    string? AssessmentId = null, string? ApplicationVersion = null, string? ApplicationBuild = null,
    string? StartedUtc = null, string? CompletedUtc = null, string? DurationMs = null,
    string? OsBuild = null, string? Architecture = null,
    string? ServerProtocol = null, string? ServerCipherSuite = null, string? HandshakeConfirmation = null,
    string? CapturedCipherSuite = null, string? CapturedClientCipherSuites = null,
    string? OpenSslErrorCategory = null, string? OpenSslErrorCodes = null);

internal static class AssessmentRules
{
    internal static Verdict ForException(Exception error)
    {
        if (error is AggregateException aggregate)
            error = aggregate.GetBaseException();
        for (Exception? item = error; item is not null; item = item.InnerException)
        {
            if (item is UnauthorizedAccessException)
                return Verdict.ACCESS_DENIED;
            int code = item is System.ComponentModel.Win32Exception native ? native.NativeErrorCode : item.HResult;
            var mapped = ForNative(code);
            if (mapped != Verdict.FAIL)
                return mapped;
            if (item is PlatformNotSupportedException or NotSupportedException)
                return Verdict.NOT_SUPPORTED;
            if (item is TimeoutException or OperationCanceledException)
                return Verdict.INCONCLUSIVE;
        }
        return Verdict.FAIL;
    }

    internal static Verdict ForNative(int status) => (uint)status switch
    {
        0 => Verdict.PASS,
        5 or 0x80070005 or 0x80090010 => Verdict.ACCESS_DENIED,
        0x80090008 or 0x80090029 or 0x80090302 => Verdict.NOT_SUPPORTED,
        0x80090331 => Verdict.INCOMPATIBLE,
        10053 or 10054 or 10060 => Verdict.INCONCLUSIVE,
        _ => Verdict.FAIL
    };

    internal static string? ErrorCode(Exception error)
    {
        for (Exception? item = error; item is not null; item = item.InnerException)
            if (item is System.ComponentModel.Win32Exception native)
                return Hex(native.NativeErrorCode);
        return Hex(error.HResult);
    }

    internal static string Hex(int status) => $"0x{status:X8}";
}

internal sealed record OpenSslInventory(string? Path, Version? Version, string[] Groups, string[] Schemes,
    string[] Suites, string[] SignatureAlgorithms, string[] KemAlgorithms, string[] Providers)
{
    internal bool Compatible => Version is not null && Version >= new Version(3, 5);
}

[SupportedOSPlatform("windows")]
internal sealed class Prerequisites
{
    internal static string PowerShell => Path.Combine(Environment.SystemDirectory,
        "WindowsPowerShell", "v1.0", "powershell.exe");

    internal List<Finding> Findings { get; } = [];
    internal OpenSslInventory OpenSsl { get; private set; } = new(null, null, [], [], [], [], [], []);
    internal bool Loopback { get; private set; }
    internal HashSet<string>? Groups { get; private set; }
    internal HashSet<string>? Suites { get; private set; }
    internal string? Role { get; private set; }

    internal async Task Inspect(string? explicitOpenSsl, CancellationToken token)
    {
        using (var windows = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
        {
            Findings.Add(new("System", Verdict.PASS,
                $"Windows {windows?.GetValue("DisplayVersion")} {windows?.GetValue("EditionID")} " +
                $"build {Environment.OSVersion.Version.Build}.{windows?.GetValue("UBR")} ({RuntimeInformation.OSArchitecture}).",
                OsBuild: $"{Environment.OSVersion.Version.Build}.{windows?.GetValue("UBR")}", Architecture: RuntimeInformation.OSArchitecture.ToString()));
        }
        Findings.Add(new("Runtime", Environment.Version.Major >= 10 ? Verdict.PASS : Verdict.PREREQUISITE_MISSING,
            RuntimeInformation.FrameworkDescription, Component: ".NET", ComponentVersion: Environment.Version.ToString()));
        using (var identity = WindowsIdentity.GetCurrent())
        {
            Role = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ? "Elevated" : "Standard";
            Findings.Add(new("Identity", Verdict.PASS, $"{Role} process token. Account names and SIDs are omitted."));
        }

        foreach (var component in new[] { "schannel.dll", "ncryptsslp.dll", "ncrypt.dll", "ncryptprov.dll",
            "bcryptprimitives.dll", "crypt32.dll", "symcryptk.dll" })
        {
            var path = Path.Combine(Environment.SystemDirectory, component);
            if (!File.Exists(path))
                continue;
            var version = FileVersionInfo.GetVersionInfo(path);
            string? product = Regex.Match(version.ProductVersion ?? "", @"\A[0-9]{1,5}(?:\.[0-9]{1,9}){1,3}").Value;
            if (product.Length == 0 || product.Count(item => item == '.') == 3 && IPAddress.TryParse(product, out _))
                product = null;
            Findings.Add(new("Component", Verdict.PASS, version.ProductVersion ?? "Version unavailable.",
                Component: component, ComponentVersion: product));
        }

        CheckStore(StoreLocation.LocalMachine);
        CheckStore(StoreLocation.CurrentUser);
        CheckProvider();

        var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        try
        {
            listener.Start();
            Loopback = true;
            Findings.Add(new("Loopback", Verdict.PASS, "IPv4 loopback can allocate an exclusive TCP port."));
        }
        catch (SocketException error)
        {
            Findings.Add(new("Loopback", Verdict.PREREQUISITE_MISSING,
                "IPv4 loopback could not bind a dynamic port. Check local networking and endpoint policy.",
                NativeError: AssessmentRules.ErrorCode(error)));
        }
        finally
        {
            listener.Stop();
        }

        OpenSsl = await FindOpenSsl(explicitOpenSsl, token);
        Findings.Add(new("OpenSSL",
            OpenSsl.Path is null ? Verdict.PREREQUISITE_MISSING : OpenSsl.Compatible ? Verdict.PASS : Verdict.INCOMPATIBLE,
            OpenSsl.Compatible ? $"OpenSSL {OpenSsl.Version}. TLS capabilities checked with provider CLI commands."
              : "Full peer tests need OpenSSL 3.5 or later. Install it from a trusted source, put it on PATH, or pass --openssl FILE.",
            Component: "OpenSSL", ComponentVersion: OpenSsl.Version?.ToString()));

        if (OpenSsl.Compatible)
        {
            Findings.Add(new("Provider", OpenSsl.Providers.Length > 0 ? Verdict.PASS : Verdict.INCONCLUSIVE,
                "OpenSSL providers: " + string.Join(", ", OpenSsl.Providers), Origin: "OpenSSL"));
            Findings.Add(new("PeerCapabilities", OpenSsl.Groups.Length > 0 && OpenSsl.Schemes.Length > 0
                ? Verdict.PASS : Verdict.INCONCLUSIVE,
                $"OpenSSL TLS groups: {string.Join(", ", OpenSsl.Groups)}. TLS signature schemes: {string.Join(", ", OpenSsl.Schemes)}.",
                Level: "Available", Origin: "OpenSSL"));
            foreach (var algorithm in new[] { "RSA", "ECDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA",
                "Composite-ML-DSA", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" })
            {
                var inventory = algorithm.StartsWith("ML-KEM", StringComparison.Ordinal)
                    ? OpenSsl.KemAlgorithms : OpenSsl.SignatureAlgorithms;
                bool present = inventory.Any(item => item.Contains(algorithm, StringComparison.OrdinalIgnoreCase));
                Findings.Add(new("Capability", present ? Verdict.PASS : Verdict.INCONCLUSIVE,
                    present ? "Provider CLI lists this algorithm." : "Algorithm was not identifiable in the provider listing.",
                    algorithm, "Available", "OpenSSL"));
            }
        }

        await ReadWindowsConfiguration(token);
    }

    private void CheckStore(StoreLocation location)
    {
        try
        {
            using var store = new X509Store(StoreName.My, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            Findings.Add(new("CertificateStore", Verdict.PASS, $"{location}\\My is readable. Existing keys were not opened."));
        }
        catch (Exception error) when (error is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException)
        {
            Findings.Add(new("CertificateStore", AssessmentRules.ForException(error),
                $"Cannot read {location}\\My. Confirm store access if running legacy thumbprint probes.",
                NativeError: AssessmentRules.ErrorCode(error)));
        }
    }

    private void CheckProvider()
    {
        int result = NCryptOpenStorageProvider(out nint provider, "Microsoft Software Key Storage Provider", 0);
        if (result == 0)
        {
            try
            {
                foreach (var (providerName, reportName) in new[]
                {
                    ("RSA", "RSA"), ("ECDSA_P256", "ECDSA"), ("ML-DSA", "ML-DSA"), ("ML-KEM", "ML-KEM"), ("SLH-DSA", "SLH-DSA")
                })
                {
                    int supported = NCryptIsAlgSupported(provider, providerName, 0);
                    Findings.Add(new("Capability", AssessmentRules.ForNative(supported),
                        "Microsoft Software Key Storage Provider algorithm query.",
                        reportName, "Available", "Windows", NativeError: AssessmentRules.Hex(supported)));
                }
            }
            finally { NCryptFreeObject(provider); }
        }
        Findings.Add(new("Provider", AssessmentRules.ForNative(result),
            result == 0 ? "Microsoft Software Key Storage Provider opened." :
                "Microsoft Software Key Storage Provider is unavailable. Check Windows cryptographic servicing.",
            Level: "Available", Origin: "Windows", NativeError: AssessmentRules.Hex(result)));
    }

    private async Task ReadWindowsConfiguration(CancellationToken token)
    {
        if (!File.Exists(PowerShell))
        {
            Findings.Add(new("WindowsConfiguration", Verdict.INCONCLUSIVE, "Windows PowerShell inventory unavailable."));
            return;
        }

        const string script = "Get-TlsEccCurve | ForEach-Object { 'GROUP=' + $_ }; " +
            "((Get-TlsCipherSuite).Name) | ForEach-Object { 'SUITE=' + $_ }; " +
            "Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object { 'KB=' + $_.HotFixID }";
        var result = await LocalProcess.Run(PowerShell, ["-NoProfile", "-NonInteractive", "-Command", script], token);
        var lines = result.Output.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        Groups = ReadList(lines, "GROUP=").SelectMany(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries)).Select(NormalizeGroup).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Suites = ReadList(lines, "SUITE=").ToHashSet(StringComparer.Ordinal);
        var updates = ReadList(lines, "KB=").Where(id => Regex.IsMatch(id, @"\AKB[0-9]{6,9}\z")).ToArray();
        Findings.Add(new("WindowsUpdates", updates.Length == 0 ? Verdict.INCONCLUSIVE : Verdict.PASS,
            updates.Length == 0 ? "Windows hotfix inventory unavailable under this token." : string.Join(", ", updates)));
        Findings.Add(new("WindowsConfiguration", Groups.Count > 0 && Suites.Count > 0 ? Verdict.PASS : Verdict.INCONCLUSIVE,
            $"Schannel configured groups: {string.Join(", ", Groups)}. Listed TLS 1.3 suites: " +
            string.Join(", ", Suites.Where(item => item.StartsWith("TLS_AES_", StringComparison.Ordinal) ||
                item.StartsWith("TLS_CHACHA20_", StringComparison.Ordinal))) +
            ". Protocol and scheme negotiation are verified separately.", Level: "Enabled", Origin: "Windows"));
        foreach (var group in new[] { "X25519", "secp256r1", "secp384r1", "X25519MLKEM768", "MLKEM512", "MLKEM768", "MLKEM1024" })
            Findings.Add(new("GroupPolicy", Groups.Count == 0 ? Verdict.INCONCLUSIVE :
                Groups.Contains(group) ? Verdict.PASS : Verdict.NOT_ENABLED,
                "Based on the current Schannel group list.", Level: "Enabled", Origin: "Windows", Group: group));
    }

    private static IEnumerable<string> ReadList(IEnumerable<string> lines, string prefix) =>
        lines.Where(line => line.StartsWith(prefix, StringComparison.Ordinal)).Select(line => line[prefix.Length..]);

    private static string NormalizeGroup(string group) => group.ToLowerInvariant() switch
    {
        "curve25519" => "X25519",
        "nistp256" => "secp256r1",
        "nistp384" => "secp384r1",
        "x25519_mlkem768" => "X25519MLKEM768",
        _ => group
    };

    private static async Task<OpenSslInventory> FindOpenSsl(string? explicitPath, CancellationToken token)
    {
        OpenSslInventory? incompatible = null;
        foreach (var path in Candidates(explicitPath).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!File.Exists(path))
                continue;
            var version = await LocalProcess.Run(path, ["version"], token);
            var match = Regex.Match(version.Output, @"\AOpenSSL (\d+\.\d+\.\d+)");
            if (!match.Success || !Version.TryParse(match.Groups[1].Value, out var number))
                continue;
            if (number < new Version(3, 5))
            {
                incompatible ??= new(path, number, [], [], [], [], [], []);
                continue;
            }

            var capabilities = await Task.WhenAll(new[] { "-tls-groups", "-tls-signature-algorithms",
                "-signature-algorithms", "-kem-algorithms", "-providers" }.Select(
                    option => LocalProcess.Run(path, ["list", option], token)));
            var ciphers = await LocalProcess.Run(path, ["ciphers", "-s", "-tls1_3"], token);
            return new(path, number, SplitColon(capabilities[0]), SplitColon(capabilities[1]), SplitColon(ciphers),
                SplitLines(capabilities[2]), SplitLines(capabilities[3]), SplitLines(capabilities[4]));
        }
        return incompatible ?? new(null, null, [], [], [], [], [], []);
    }

    private static string[] SplitColon(ProcessOutput result) => result.ExitCode == 0
        ? result.Output.Trim().Split(':', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) : [];

    private static string[] SplitLines(ProcessOutput result) => result.ExitCode == 0
        ? result.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) : [];

    private static IEnumerable<string> Candidates(string? explicitPath)
    {
        if (explicitPath is not null)
        {
            yield return Path.GetFullPath(explicitPath);
            yield break;
        }

        foreach (var entry in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            var path = entry.Trim().Trim('"');
            if (Path.IsPathFullyQualified(path))
                yield return Path.Combine(path, "openssl.exe");
        }

        foreach (var root in new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) })
            foreach (var installation in new[] { "FireDaemon OpenSSL 3", "OpenSSL-Win64", "OpenSSL-Win32", "OpenSSL" })
                if (!string.IsNullOrEmpty(root))
                    yield return Path.Combine(root, installation, "bin", "openssl.exe");

        foreach (var hive in new[] { Registry.LocalMachine, Registry.CurrentUser })
        {
            using var uninstall = hive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
            if (uninstall is null)
                continue;
            foreach (var name in uninstall.GetSubKeyNames())
            {
                using var package = uninstall.OpenSubKey(name);
                if (package?.GetValue("DisplayName") is string display &&
                    display.Contains("OpenSSL", StringComparison.OrdinalIgnoreCase) &&
                    package.GetValue("InstallLocation") is string location && Path.IsPathFullyQualified(location))
                    yield return Path.Combine(location, "bin", "openssl.exe");
            }
        }
        var systemDrive = Path.GetPathRoot(Environment.SystemDirectory);
        if (systemDrive is not null)
            yield return Path.Combine(systemDrive, "FireDaemon OpenSSL 3", "bin", "openssl.exe");
    }

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptOpenStorageProvider(out nint provider, string name, uint flags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptIsAlgSupported(nint provider, string algorithm, int flags);

    [DllImport("ncrypt.dll")]
    private static extern int NCryptFreeObject(nint handle);
}
