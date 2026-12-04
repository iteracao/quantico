using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

[SupportedOSPlatform("windows")]
internal static unsafe class NativeDiagnostics
{
    private const uint AcquireCompareKey = 0x4;
    private const uint AcquireNoHealing = 0x8;
    private const uint Silent = 0x40;
    private const uint AcquireOnlyNCrypt = 0x40000;
    private const uint NCryptKeySpec = 0xFFFFFFFF;
    private const uint CertKeyProviderInfo = 2;
    private const uint SchCredentialsVersion = 5;
    private const uint SecPkgCredInbound = 1;
    private const uint SpProtTls13 = 0x3000;
    private const uint PadPss = 0x8;

    public static int Run(X509Certificate2 certificate, Action<string> log)
    {
        using var identity = WindowsIdentity.GetCurrent();
        bool administrator = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        log($"Native process identity={identity.Name} | AdministratorToken={administrator} | Architecture={RuntimeInformation.ProcessArchitecture}");
        nint context = certificate.Handle;

        // Test the store context before obtaining any other handle to its private key.
        int defaults = ProbeSchannel(context, tls13Only: false, log);
        int tls13 = ProbeSchannel(context, tls13Only: true, log);
        ProbeProvider(context, log);
        bool signed = ProbeKey(context, certificate.PublicKey.Oid.Value, log);
        GC.KeepAlive(certificate);
        return signed && defaults == 0 && tls13 == 0 ? 0 : 1;
    }

    internal static int AcquireServerCredential(X509Certificate2 certificate)
    {
        int result = ProbeSchannel(certificate.Handle, tls13Only: true, _ => { });
        GC.KeepAlive(certificate);
        return result;
    }

    internal static int AcquirePrivateKey(X509Certificate2 certificate)
    {
        if (!CryptAcquireCertificatePrivateKey(certificate.Handle,
            AcquireOnlyNCrypt | AcquireCompareKey | AcquireNoHealing | Silent, 0,
            out var key, out var keySpec, out var callerFree))
            return Marshal.GetLastPInvokeError();

        if (callerFree)
        {
            if (keySpec == NCryptKeySpec)
                NCryptFreeObject(key);
            else
                CryptReleaseContext(key, 0);
        }
        GC.KeepAlive(certificate);
        return 0;
    }

    private static int ProbeSchannel(nint context, bool tls13Only, Action<string> log)
    {
        var parameters = new TlsParameters { DisabledProtocols = ~SpProtTls13 };
        var credentials = new SchCredentials
        {
            Version = SchCredentialsVersion,
            CredentialCount = 1,
            Credentials = &context,
            TlsParameterCount = tls13Only ? 1u : 0u,
            TlsParameters = tls13Only ? &parameters : null
        };
        int status = AcquireCredentialsHandleW(0, "Microsoft Unified Security Protocol Provider",
            SecPkgCredInbound, 0, &credentials, 0, 0, out var handle, out _);
        Report($"AcquireCredentialsHandleW ({(tls13Only ? "TLS 1.3 only" : "system defaults")})", status, log);
        if (status == 0)
            FreeCredentialsHandle(ref handle);
        return status;
    }

    private static void ProbeProvider(nint context, Action<string> log)
    {
        int length = 0;
        if (!CertGetCertificateContextProperty(context, CertKeyProviderInfo, null, ref length))
        {
            Report("CERT_KEY_PROV_INFO", Marshal.GetLastPInvokeError(), log);
            return;
        }

        var buffer = new byte[length];
        fixed (byte* pointer = buffer)
        {
            if (!CertGetCertificateContextProperty(context, CertKeyProviderInfo, pointer, ref length))
            {
                Report("CERT_KEY_PROV_INFO", Marshal.GetLastPInvokeError(), log);
                return;
            }

            var info = (KeyProviderInfo*)pointer;
            log($"CERT_KEY_PROV_INFO | Provider={Marshal.PtrToStringUni(info->Provider)} " +
                $"| ProviderType={info->ProviderType} | Flags=0x{info->Flags:X8} " +
                $"| KeySpec=0x{info->KeySpec:X8} | ContainerPresent={info->Container != 0}");
            if (info->ProviderType == 0 && Marshal.PtrToStringUni(info->Provider) is { } provider &&
                Marshal.PtrToStringUni(info->Container) is { } container)
                ProbeContainer(provider, container, log);
        }
    }

    private static void ProbeContainer(string provider, string container, Action<string> log)
    {
        const uint machineKey = 0x20;
        int status = NCryptOpenStorageProvider(out var handle, provider, 0);
        Report("NCryptOpenStorageProvider", status, log);
        if (status != 0)
            return;

        try
        {
            foreach (uint scope in new[] { machineKey, 0u })
            {
                status = NCryptOpenKey(handle, out var key, container, 0, scope | Silent);
                Report($"NCryptOpenKey ({(scope == machineKey ? "machine" : "current user")}, silent)", status, log);
                if (status == 0)
                    NCryptFreeObject(key);
            }
        }
        finally
        {
            NCryptFreeObject(handle);
        }
    }

    private static bool ProbeKey(nint context, string? oid, Action<string> log)
    {
        uint acquireFlags = AcquireOnlyNCrypt | AcquireCompareKey | AcquireNoHealing | Silent;
        if (!CryptAcquireCertificatePrivateKey(context, acquireFlags, 0, out var key, out var keySpec, out var callerFree))
        {
            Report("CryptAcquireCertificatePrivateKey (CNG only, compare key, silent)", Marshal.GetLastPInvokeError(), log);
            return false;
        }

        try
        {
            log($"CryptAcquireCertificatePrivateKey | Status=0x00000000 | KeySpec=0x{keySpec:X8} | CallerFree={callerFree}");
            if (keySpec != NCryptKeySpec)
                return false;

            ReportProperty(key, "Algorithm Name", text: true, log);
            ReportProperty(key, "Key Type", text: false, log);
            ReportProperty(key, "Key Usage", text: false, log);
            ReportProperty(key, "Export Policy", text: false, log);
            ReportProperty(key, "UI Policy", text: false, log);

            byte[] message = "QuantumDiagnostics local CNG signing probe"u8.ToArray();
            if (oid == "2.16.840.1.101.3.4.3.18")
                return SignAndVerify(key, message, null, 0, log);
            if (oid == "1.2.840.113549.1.1.1")
            {
                fixed (char* sha256 = "SHA256")
                {
                    var padding = new PssPadding { Algorithm = sha256, SaltLength = 32 };
                    return SignAndVerify(key, SHA256.HashData(message), &padding, PadPss, log);
                }
            }

            log($"Signing probe has no parameters for public-key OID {oid}.");
            return false;
        }
        finally
        {
            if (callerFree)
            {
                if (keySpec == NCryptKeySpec)
                    NCryptFreeObject(key);
                else
                    CryptReleaseContext(key, 0);
            }
        }
    }

    private static bool SignAndVerify(nint key, byte[] input, void* padding, uint flags, Action<string> log)
    {
        int status = NCryptSignHash(key, padding, input, input.Length, null, 0, out int size, flags | Silent);
        Report("NCryptSignHash (size)", status, log);
        if (status != 0)
            return false;

        var signature = new byte[size];
        status = NCryptSignHash(key, padding, input, input.Length, signature, signature.Length, out int written, flags | Silent);
        Report($"NCryptSignHash ({written} bytes)", status, log);
        if (status != 0)
            return false;

        status = NCryptVerifySignature(key, padding, input, input.Length, signature, written, flags | Silent);
        Report("NCryptVerifySignature", status, log);
        if (status != 0)
            return false;

        input[0] ^= 1;
        int tampered = NCryptVerifySignature(key, padding, input, input.Length, signature, written, flags | Silent);
        Report("NCryptVerifySignature (tampered input, expects NTE_BAD_SIGNATURE)", tampered, log);
        return tampered == unchecked((int)0x80090006);
    }

    private static void ReportProperty(nint key, string property, bool text, Action<string> log)
    {
        int status = NCryptGetProperty(key, property, null, 0, out int size, Silent);
        if (status != 0)
        {
            Report($"NCryptGetProperty ({property})", status, log);
            return;
        }

        var value = new byte[size];
        status = NCryptGetProperty(key, property, value, value.Length, out int written, Silent);
        if (status != 0)
        {
            Report($"NCryptGetProperty ({property})", status, log);
            return;
        }

        string display = text ? Encoding.Unicode.GetString(value, 0, written).TrimEnd('\0') : $"({written} bytes)";
        if (property == "UI Policy" && written >= 8)
            display = $"Version={BitConverter.ToUInt32(value)} Flags=0x{BitConverter.ToUInt32(value, 4):X8}";
        else if (!text && written == 4)
            display = $"0x{BitConverter.ToUInt32(value):X8}";
        log($"NCryptGetProperty | {property}={display}");
    }

    private static void Report(string operation, int status, Action<string> log) =>
        log($"{operation} | Status=0x{status:X8} | {new Win32Exception(status).Message}");

    [StructLayout(LayoutKind.Sequential)]
    private struct KeyProviderInfo
    {
        public nint Container, Provider;
        public uint ProviderType, Flags, ParameterCount;
        public nint Parameters;
        public uint KeySpec;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SchCredentials
    {
        public uint Version, CredentialFormat, CredentialCount;
        public nint* Credentials;
        public nint RootStore;
        public uint MapperCount;
        public nint Mappers;
        public uint SessionLifespan, Flags, TlsParameterCount;
        public TlsParameters* TlsParameters;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TlsParameters
    {
        public uint AlpnCount;
        public nint AlpnIds;
        public uint DisabledProtocols, DisabledCryptoCount;
        public nint DisabledCrypto;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityHandle { public nint Lower, Upper; }

    [StructLayout(LayoutKind.Sequential)]
    private struct PssPadding { public char* Algorithm; public int SaltLength; }

    [DllImport("secur32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int AcquireCredentialsHandleW(nint principal, string package, uint use, nint logonId,
        SchCredentials* authData, nint getKey, nint getKeyArgument, out SecurityHandle handle, out long expiry);

    [DllImport("secur32.dll")]
    private static extern int FreeCredentialsHandle(ref SecurityHandle handle);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertGetCertificateContextProperty(nint context, uint property, byte* data, ref int length);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptAcquireCertificatePrivateKey(nint context, uint flags, nint reserved,
        out nint key, out uint keySpec, [MarshalAs(UnmanagedType.Bool)] out bool callerFree);

    [DllImport("advapi32.dll")]
    private static extern bool CryptReleaseContext(nint provider, uint flags);

    [DllImport("ncrypt.dll")]
    private static extern int NCryptFreeObject(nint handle);

    [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenStorageProvider(out nint handle, string provider, uint flags);

    [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenKey(nint provider, out nint key, string name, uint legacyKeySpec, uint flags);

    [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int NCryptGetProperty(nint handle, string property, byte[]? data, int length, out int result, uint flags);

    [DllImport("ncrypt.dll")]
    private static extern int NCryptSignHash(nint key, void* padding, byte[] input, int inputLength,
        [Out] byte[]? signature, int signatureLength, out int result, uint flags);

    [DllImport("ncrypt.dll")]
    private static extern int NCryptVerifySignature(nint key, void* padding, byte[] input, int inputLength,
        byte[] signature, int signatureLength, uint flags);
}
