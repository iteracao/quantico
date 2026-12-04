using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

[SupportedOSPlatform("windows")]
internal sealed class OpenSslControl : IDisposable
{
    private nint crypto, ssl, context;

    internal OpenSslControl(string executable, Version expected)
    {
        string directory = Path.GetDirectoryName(Path.GetFullPath(executable))!;
        try
        {
            string suffix = new[] { "-3-x64.dll", "-3.dll" }.FirstOrDefault(candidate =>
                File.Exists(Path.Combine(directory, "libcrypto" + candidate)) &&
                File.Exists(Path.Combine(directory, "libssl" + candidate)))
                ?? throw new OpenSslFailure("RuntimeCompatibility");
            crypto = Load(Path.Combine(directory, "libcrypto" + suffix));
            ssl = Load(Path.Combine(directory, "libssl" + suffix));
            Initialize(expected);
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    private static nint Load(string path)
    {
        const uint secureSearch = 0x100 | 0x1000;
        nint handle = LoadLibraryExW(path, 0, secureSearch);
        return handle != 0 ? handle : throw new OpenSslFailure("RuntimeCompatibility");
    }

    private unsafe void Initialize(Version expected)
    {
        var version = (delegate* unmanaged[Cdecl]<int, nint>)Export(crypto, "OpenSSL_version");
        string versionText = Marshal.PtrToStringAnsi(version(0)) ?? "";
        var number = System.Text.RegularExpressions.Regex.Match(versionText, @"\AOpenSSL (\d+\.\d+\.\d+)").Groups[1].Value;
        if (!Version.TryParse(number, out var actual) || actual != expected)
            throw new OpenSslFailure("RuntimeCompatibility");

        ClearErrors();
        var method = (delegate* unmanaged[Cdecl]<nint>)Export(ssl, "TLS_server_method");
        var create = (delegate* unmanaged[Cdecl]<nint, nint>)Export(ssl, "SSL_CTX_new");
        context = create(method());
        if (context == 0)
            throw NativeFailure("Context");
        var control = (delegate* unmanaged[Cdecl]<nint, int, int, nint, int>)Export(ssl, "SSL_CTX_ctrl");
        // SSL_CTRL_SET_{MIN,MAX}_PROTO_VERSION. Windows C long is 32 bits.
        if (control(context, 123, 0x0304, 0) != 1 || control(context, 124, 0x0304, 0) != 1)
            throw NativeFailure("Context");
    }

    internal async Task LoadIdentity(string executable, string algorithm, CancellationToken token)
    {
        using var buffer = new MemoryStream(1024 * 1024);
        try
        {
            await LabCertificates.GenerateOpenSsl(executable, algorithm, "QUANTICO-" + Guid.NewGuid().ToString("N"), buffer, token);
            InstallIdentity(buffer.GetBuffer().AsSpan(0, checked((int)buffer.Length)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.GetBuffer());
        }
    }

    private unsafe void InstallIdentity(ReadOnlySpan<byte> pem)
    {
        int certificateStart = pem.IndexOf("-----BEGIN CERTIFICATE-----"u8);
        if (certificateStart <= 0)
            throw new OpenSslFailure("Identity");
        var createBio = (delegate* unmanaged[Cdecl]<byte*, int, nint>)Export(crypto, "BIO_new_mem_buf");
        var freeBio = (delegate* unmanaged[Cdecl]<nint, int>)Export(crypto, "BIO_free");
        var readKey = (delegate* unmanaged[Cdecl]<nint, nint, nint, nint, nint>)Export(crypto, "PEM_read_bio_PrivateKey");
        var readCert = (delegate* unmanaged[Cdecl]<nint, nint, nint, nint, nint>)Export(crypto, "PEM_read_bio_X509");
        var freeKey = (delegate* unmanaged[Cdecl]<nint, void>)Export(crypto, "EVP_PKEY_free");
        var freeCert = (delegate* unmanaged[Cdecl]<nint, void>)Export(crypto, "X509_free");
        var useKey = (delegate* unmanaged[Cdecl]<nint, nint, int>)Export(ssl, "SSL_CTX_use_PrivateKey");
        var useCert = (delegate* unmanaged[Cdecl]<nint, nint, int>)Export(ssl, "SSL_CTX_use_certificate");
        var check = (delegate* unmanaged[Cdecl]<nint, int>)Export(ssl, "SSL_CTX_check_private_key");

        fixed (byte* bytes = pem)
        {
            ClearErrors();
            nint keyBio = 0, certBio = 0, key = 0, cert = 0;
            try
            {
                keyBio = createBio(bytes, certificateStart);
                certBio = createBio(bytes + certificateStart, pem.Length - certificateStart);
                if (keyBio != 0 && certBio != 0)
                {
                    key = readKey(keyBio, 0, 0, 0);
                    cert = readCert(certBio, 0, 0, 0);
                }
                if (key == 0 || cert == 0 || useCert(context, cert) != 1 || useKey(context, key) != 1 || check(context) != 1)
                    throw NativeFailure("Identity");
            }
            finally
            {
                freeKey(key);
                freeCert(cert);
                freeBio(keyBio);
                freeBio(certBio);
            }
        }
    }

    internal async Task<ServerResult> Serve(TcpListener listener, CancellationToken token)
    {
        try
        {
            using var client = await listener.AcceptTcpClientAsync(token);
            client.ReceiveTimeout = 6000;
            client.SendTimeout = 6000;
            using var cancellation = token.Register(() =>
            {
                try { client.Client.Shutdown(SocketShutdown.Both); }
                catch (Exception error) when (error is SocketException or ObjectDisposedException) { }
            });
            return await Task.Run(() => Authenticate(client.Client), token);
        }
        catch (Exception error) when (error is IOException or SocketException or OperationCanceledException or
            CryptographicException or NotSupportedException)
        {
            return new(false, error);
        }
    }

    private unsafe ServerResult Authenticate(Socket socket)
    {
        var create = (delegate* unmanaged[Cdecl]<nint, nint>)Export(ssl, "SSL_new");
        var release = (delegate* unmanaged[Cdecl]<nint, void>)Export(ssl, "SSL_free");
        var setSocket = (delegate* unmanaged[Cdecl]<nint, int, int>)Export(ssl, "SSL_set_fd");
        var accept = (delegate* unmanaged[Cdecl]<nint, int>)Export(ssl, "SSL_accept");
        var getError = (delegate* unmanaged[Cdecl]<nint, int, int>)Export(ssl, "SSL_get_error");
        var shutdown = (delegate* unmanaged[Cdecl]<nint, int>)Export(ssl, "SSL_shutdown");
        var getProtocol = (delegate* unmanaged[Cdecl]<nint, int>)Export(ssl, "SSL_version");
        var getCipher = (delegate* unmanaged[Cdecl]<nint, nint>)Export(ssl, "SSL_get_current_cipher");
        var cipherId = (delegate* unmanaged[Cdecl]<nint, ushort>)Export(ssl, "SSL_CIPHER_get_protocol_id");
        ClearErrors();
        nint session = create(context);
        if (session == 0)
            return new(false, NativeFailure("Context"));
        try
        {
            long descriptor = socket.Handle;
            if (descriptor is < 0 or > int.MaxValue || setSocket(session, (int)descriptor) != 1)
                return new(false, NativeFailure("Socket"));
            ClearErrors();
            int accepted = accept(session);
            if (accepted != 1)
            {
                int error = getError(session, accepted);
                return new(false, NativeFailure(error switch
                {
                    1 => "TlsProtocol",
                    2 or 3 => "Timeout",
                    6 => "PeerClosed",
                    _ => "Socket"
                }));
            }
            string protocol = $"0x{getProtocol(session):X4}";
            nint cipher = getCipher(session);
            string? suite = cipher == 0 ? null : $"0x{cipherId(cipher):X4}";
            _ = shutdown(session);
            return new(true, Protocol: protocol, Suite: suite);
        }
        finally { release(session); }
    }

    private static nint Export(nint module, string name) => NativeLibrary.GetExport(module, name);

    private unsafe void ClearErrors() => ((delegate* unmanaged[Cdecl]<void>)Export(crypto, "ERR_clear_error"))();

    private unsafe OpenSslFailure NativeFailure(string category)
    {
        var dequeue = (delegate* unmanaged[Cdecl]<uint>)Export(crypto, "ERR_get_error");
        var codes = new List<string>();
        for (int i = 0; i < 8; i++)
        {
            uint code = dequeue();
            if (code == 0)
                break;
            codes.Add($"0x{code:X8}");
            if (code is 0x0A0000C1 or 0x0A000076)
                category = "AlgorithmRejected";
        }
        return new(category, string.Join(',', codes));
    }

    public unsafe void Dispose()
    {
        if (context != 0)
        {
            ((delegate* unmanaged[Cdecl]<nint, void>)Export(ssl, "SSL_CTX_free"))(context);
            context = 0;
        }
        if (ssl != 0)
        {
            NativeLibrary.Free(ssl);
            ssl = 0;
        }
        if (crypto != 0)
        {
            NativeLibrary.Free(crypto);
            crypto = 0;
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern nint LoadLibraryExW(string filename, nint reserved, uint flags);
}
