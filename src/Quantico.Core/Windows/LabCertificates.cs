#pragma warning disable SYSLIB5006 // .NET 10 PQC APIs are experimental. Failures are reported as scoped findings.
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32.SafeHandles;

[SupportedOSPlatform("windows")]
internal sealed class LabKeyLease : IDisposable
{
    private static readonly CngProvider Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
    private const string Prefix = "QUANTICO-lab-";
    private const string Marker = "QUANTICO key lease v1";
    private const string OwnershipProperty = "QUANTICO Lease Owner";
    private readonly string path;
    private readonly FileStream lease;
    private readonly bool machine;

    internal string Name { get; }

    internal LabKeyLease(string directory, bool machine)
    {
        EnsureDirectory(directory);
        Name = Prefix + Guid.NewGuid().ToString("N");
        this.machine = machine;
        path = Path.Combine(directory, Name + ".lease");
        lease = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        try
        {
            lease.Write(Encoding.ASCII.GetBytes(Marker + (machine ? ":machine" : ":user")));
            lease.Flush(flushToDisk: true);
        }
        catch
        {
            lease.Dispose();
            File.Delete(path);
            throw;
        }
    }

    private static void EnsureDirectory(string directory)
    {
        Directory.CreateDirectory(directory);
        if (File.GetAttributes(directory).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("The laboratory manifest directory must not be a reparse point.");
    }

    internal CngKey Create(string algorithm) => CreateKey(algorithm, Name, machine);

    internal static CngKey CreateEphemeral(string algorithm) => CreateKey(algorithm, null, false);

    private static CngKey CreateKey(string algorithm, string? name, bool machine)
    {
        var parameters = new CngKeyCreationParameters
        {
            Provider = Provider, ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing,
            KeyCreationOptions = machine ? CngKeyCreationOptions.MachineKey : CngKeyCreationOptions.None
        };
        if (algorithm == "RSA")
            parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
        else if (algorithm.StartsWith("ML-DSA-", StringComparison.Ordinal))
            parameters.Parameters.Add(new CngProperty("ParameterSetName",
                Encoding.Unicode.GetBytes(algorithm[7..] + '\0'), CngPropertyOptions.None));

        if (name is not null)
            parameters.Parameters.Add(new CngProperty(OwnershipProperty, Encoding.ASCII.GetBytes(name),
                CngPropertyOptions.CustomProperty | CngPropertyOptions.Persist));

        return CngKey.Create(new CngAlgorithm(algorithm switch
        {
            "ECDSA" => CngAlgorithm.ECDsaP256.Algorithm,
            "RSA" => CngAlgorithm.Rsa.Algorithm,
            _ => "ML-DSA"
        }), name, parameters);
    }

    internal unsafe CngKey ImportPkcs8(byte[] key)
    {
        const int PkcsKeyName = 45;
        const int Silent = 0x40;
        const int MachineKey = 0x20;
        const int DoNotFinalize = 0x400;
        const uint PersistCustomProperty = 0xC0000000;
        Check(NCryptOpenStorageProvider(out var provider, Provider.Provider, 0));
        using (provider)
        fixed (char* name = Name)
        {
            var parameter = new NativeBuffer { Size = (Name.Length + 1) * sizeof(char), Type = PkcsKeyName, Data = name };
            var descriptor = new NativeBufferDescriptor { Count = 1, Buffers = &parameter };
            Check(NCryptImportKey(provider, 0, "PKCS8_PRIVATEKEY", &descriptor, out var imported, key, key.Length,
                Silent | DoNotFinalize | (machine ? MachineKey : 0)));
            using (imported)
            {
                var ownership = Encoding.ASCII.GetBytes(Name);
                Check(NCryptSetProperty(imported, OwnershipProperty, ownership, ownership.Length, PersistCustomProperty));
                Check(NCryptSetProperty(imported, "Export Policy", new byte[4], 4, 0));
                Check(NCryptFinalizeKey(imported, Silent));
                return CngKey.Open(imported, CngKeyHandleOpenOptions.None);
            }
        }
    }

    private static void Check(int result)
    {
        if (result != 0)
            throw new CryptographicException(result);
    }

    public void Dispose()
    {
        try
        {
            RemoveKey(Name, machine);
        }
        catch
        {
            // Preserve the lease for explicit recovery.
            lease.Dispose();
            throw;
        }
        lease.Dispose();
        File.Delete(path);
    }

    internal static (int Removed, int Retained) Recover(string directory)
    {
        if (!Directory.Exists(directory))
            return (0, 0);
        EnsureDirectory(directory);
        int removed = 0;
        int retained = 0;
        foreach (var file in Directory.EnumerateFiles(directory, Prefix + "*.lease"))
        {
            string name = Path.GetFileNameWithoutExtension(file);
            if (!Guid.TryParseExact(name[Prefix.Length..], "N", out _) ||
                File.GetAttributes(file).HasFlag(FileAttributes.ReparsePoint))
            {
                retained++;
                continue;
            }

            try
            {
                using (var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None))
                using (var reader = new StreamReader(stream, Encoding.ASCII))
                {
                    if (stream.Length != Marker.Length + 5 && stream.Length != Marker.Length + 8)
                    {
                        retained++;
                        continue;
                    }
                    var marker = reader.ReadToEnd();
                    if (marker != Marker + ":user" && marker != Marker + ":machine")
                    {
                        retained++;
                        continue;
                    }
                    bool machine = marker.EndsWith(":machine", StringComparison.Ordinal);
                    if (machine && !IsElevated())
                    {
                        retained++;
                        continue;
                    }
                    RemoveKey(name, machine);
                }
                File.Delete(file);
                removed++;
            }
            catch (Exception error) when (error is IOException or CryptographicException or UnauthorizedAccessException)
            {
                retained++;
            }
        }
        return (removed, retained);
    }

    private static bool IsElevated()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(identity).IsInRole(
            System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    private static void RemoveKey(string name, bool machine)
    {
        var options = CngKeyOpenOptions.Silent | (machine ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None);
        if (!CngKey.Exists(name, Provider, options))
            return;
        using var key = CngKey.Open(name, Provider, options);
        var property = key.GetProperty(OwnershipProperty, CngPropertyOptions.CustomProperty);
        if (!property.GetValue().AsSpan().SequenceEqual(Encoding.ASCII.GetBytes(name)))
            throw new CryptographicException("Key ownership could not be verified.");
        key.Delete();
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct NativeBuffer
    {
        public int Size, Type;
        public void* Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct NativeBufferDescriptor
    {
        public int Version, Count;
        public NativeBuffer* Buffers;
    }

    [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int NCryptSetProperty(SafeNCryptKeyHandle key, string property, byte[] input, int length, uint flags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptFinalizeKey(SafeNCryptKeyHandle key, int flags);

    [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenStorageProvider(out SafeNCryptProviderHandle provider, string name, int flags);

    [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern unsafe int NCryptImportKey(SafeNCryptProviderHandle provider, nint importKey, string blobType,
        NativeBufferDescriptor* parameters, out SafeNCryptKeyHandle key, byte[] input, int length, int flags);
}

[SupportedOSPlatform("windows")]
internal static class LabCertificates
{
    internal static X509Certificate2 CreateWindows(CngKey key, string algorithm, string marker)
    {
        switch (algorithm)
        {
            case "RSA":
                using (var rsa = new RSACng(key))
                    return Finish(new($"CN=localhost, OU={marker}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            case "ECDSA":
                using (var ecdsa = new ECDsaCng(key))
                    return Finish(new($"CN=localhost, OU={marker}", ecdsa, HashAlgorithmName.SHA256));
            default:
                using (var mldsa = new MLDsaCng(key))
                    return Finish(new($"CN=localhost, OU={marker}", mldsa));
        }
    }

    private static X509Certificate2 Finish(CertificateRequest request)
    {
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        var now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddMinutes(-2), now.AddDays(1));
    }

    internal static async Task<X509Certificate2> CreateOpenSsl(string executable, string algorithm, LabKeyLease lease,
        CancellationToken token)
    {
        // OpenSSL writes the laboratory key and public certificate to a private pipe.
        // No private PEM/PFX file, password, or command output is retained.
        using var pipe = new MemoryStream(1024 * 1024);
        try
        {
            await GenerateOpenSsl(executable, algorithm, lease.Name, pipe, token);
            return Import(pipe, lease, algorithm);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pipe.GetBuffer());
        }
    }

    internal static async Task GenerateOpenSsl(string executable, string algorithm, string marker, MemoryStream pipe,
        CancellationToken token)
    {
        var keyArgs = algorithm switch
        {
            "RSA" => new[] { "-newkey", "rsa:2048" },
            "ECDSA" => ["-newkey", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1"],
            _ => ["-newkey", algorithm]
        };
        var result = await LocalProcess.RunSensitive(executable,
            ["req", "-new", "-x509", .. keyArgs, "-noenc", "-batch",
             "-subj", $"/CN=localhost/OU={marker}", "-days", "1",
             "-addext", "subjectAltName=DNS:localhost", "-addext", "basicConstraints=critical,CA:FALSE",
             "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth",
             "-keyout", "-", "-out", "-"], pipe, token);
        if (result.ExitCode != 0)
            throw new CryptographicException("OpenSSL laboratory certificate generation failed.");
    }

    private static X509Certificate2 Import(MemoryStream pipe, LabKeyLease lease, string algorithm)
    {
        char[] pem = Encoding.ASCII.GetChars(pipe.GetBuffer(), 0, (int)pipe.Length);
        try
        {
            ReadOnlySpan<char> tail = pem;
            if (!PemEncoding.TryFind(tail, out var keyBlock) || !tail[keyBlock.Label].SequenceEqual("PRIVATE KEY") ||
                !PemEncoding.TryFind(tail[keyBlock.Location.End..], out var certificateBlock))
                throw new CryptographicException("Unexpected certificate generator output.");
            byte[] pkcs8 = new byte[keyBlock.DecodedDataLength];
            try
            {
                if (!Convert.TryFromBase64Chars(tail[keyBlock.Base64Data], pkcs8, out _))
                    throw new CryptographicException("Invalid generated key.");
                using var certificate = X509Certificate2.CreateFromPem(tail[keyBlock.Location.End..][certificateBlock.Location]);
                using var key = lease.ImportPkcs8(pkcs8);

                switch (algorithm)
                {
                    case "RSA":
                        using (var rsa = new RSACng(key))
                            return certificate.CopyWithPrivateKey(rsa);
                    case "ECDSA":
                        using (var ecdsa = new ECDsaCng(key))
                            return certificate.CopyWithPrivateKey(ecdsa);
                    default:
                        using (var mldsa = new MLDsaCng(key))
                            return certificate.CopyWithPrivateKey(mldsa);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }
        }
        finally
        {
            Array.Clear(pem);
        }
    }
}
#pragma warning restore SYSLIB5006
