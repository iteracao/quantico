using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

internal sealed record ClientOffer(string Suites, string Groups, string Schemes, string CertificateSchemes);

internal static class AssessmentTls
{
    internal static readonly string[] Groups = ["X25519", "secp256r1", "secp384r1", "X25519MLKEM768"];
    internal static readonly string[] Suites = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"];

    internal static async Task<Finding> Test(string openSsl, X509Certificate2 certificate, string algorithm,
        string origin, string group, string suite, string scheme, CancellationToken token, bool tls12 = false)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));
        var listener = CreateListener();
        Task<(bool Success, Exception? Error)>? server = null;
        try
        {
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            server = Accept(listener, certificate, tls12 ? SslProtocols.Tls12 : SslProtocols.Tls13, deadline.Token);
            string[] mode = tls12 ? ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"] :
                ["-tls1_3", "-ciphersuites", suite];
            var peer = await LocalProcess.Run(openSsl,
                ["s_client", "-connect", $"127.0.0.1:{port}", "-servername", "localhost", .. mode,
                 "-groups", group, "-sigalgs", scheme, "-brief", "-msg", "-ign_eof", "-no_ticket"],
                deadline.Token, timeoutSeconds: 12);
            if (peer.ExitCode == ProcessOutput.Unavailable || !peer.Output.Contains("ClientHello", StringComparison.Ordinal))
                deadline.Cancel();
            var (success, error) = await server;
            var offer = ReadOpenSslOffer(peer.Output);
            string? signature = Regex.Match(peer.Error, @"(?m)^Signature type:\s*([a-zA-Z0-9_]+)").Groups[1].Value;
            if (signature.Length == 0)
                signature = null;
            bool clientSucceeded = peer.Error.Contains("CONNECTION ESTABLISHED", StringComparison.Ordinal) &&
                peer.Error.Contains($"Ciphersuite: {(tls12 ? "ECDHE-RSA-AES128-GCM-SHA256" : suite)}", StringComparison.Ordinal) &&
                (tls12 || signature == scheme);
            var status = success && clientSucceeded ? Verdict.PASS :
                error is not null ? AssessmentRules.ForException(error) : Verdict.INCONCLUSIVE;
            string protocol = tls12 ? "TLS 1.2" : "TLS 1.3";
            string detail = status == Verdict.PASS ? $"{protocol} established. OpenSSL signature: {signature ?? "not reported"}."
                : status == Verdict.INCOMPATIBLE ? "Schannel rejected the offered algorithm combination. Compare the RSA control and ClientHello."
                : success ? $"Schannel authenticated, but OpenSSL did not confirm the requested negotiation (exit {peer.ExitCode})."
                : "TLS failed before both peers confirmed negotiation. Inspect native status and credential results.";
            if (peer.Error.Contains("Verification error:", StringComparison.Ordinal))
                detail += " OpenSSL reported a chain trust warning for the laboratory certificate.";
            if (peer.Error.Contains("alert number 70", StringComparison.Ordinal) ||
                peer.Error.Contains("alert protocol version", StringComparison.Ordinal))
                detail += " The client received a protocol_version alert.";

            return new(tls12 ? "TlsProtocol" : "TlsHandshake", status, detail, algorithm, "Interoperable", origin, group, tls12 ? null : suite,
                error is null ? null : AssessmentRules.ErrorCode(error), ClientHelloCipherSuites: offer?.Suites,
                SupportedGroups: offer?.Groups, SignatureAlgorithms: offer?.Schemes,
                SignatureAlgorithmsCert: offer?.CertificateSchemes, PeerSignature: tls12 ? null : signature, Protocol: protocol);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            return new(tls12 ? "TlsProtocol" : "TlsHandshake", Verdict.INCONCLUSIVE, "TLS deadline elapsed.", algorithm, "Interoperable", origin, group,
                tls12 ? null : suite, Protocol: tls12 ? "TLS 1.2" : "TLS 1.3");
        }
        finally
        {
            deadline.Cancel();
            listener.Stop();
            if (server is not null)
                await server;
        }
    }

    internal static async Task<ClientOffer?> CaptureSchannelOffer(CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var listener = CreateListener();
        Task? handshake = null;
        try
        {
            listener.Start();
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port, deadline.Token);
            using var tls = new SslStream(client.GetStream());
            handshake = tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost", EnabledSslProtocols = SslProtocols.Tls13, AllowTlsResume = false
            }, deadline.Token);
            using var sink = await listener.AcceptTcpClientAsync(deadline.Token);
            using var stream = sink.GetStream();
            using var hello = new MemoryStream();
            byte[] header = new byte[5];
            while (hello.Length < 64 * 1024)
            {
                await stream.ReadExactlyAsync(header, deadline.Token);
                int length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3));
                if (header[0] != 22 || length is 0 or > 16384)
                    return null;
                byte[] record = new byte[length];
                await stream.ReadExactlyAsync(record, deadline.Token);
                hello.Write(record);
                var offer = DecodeHello(hello.ToArray());
                if (offer is not null)
                    return offer;
            }
            return null;
        }
        catch (Exception error) when (error is IOException or SocketException ||
            error is OperationCanceledException && !token.IsCancellationRequested)
        {
            return null;
        }
        finally
        {
            deadline.Cancel();
            listener.Stop();
            if (handshake is not null)
                try { await handshake; }
                catch (Exception error) when (error is AuthenticationException or IOException or OperationCanceledException or ObjectDisposedException) { }
        }
    }

    private static TcpListener CreateListener() => new(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };

    private static async Task<(bool, Exception?)> Accept(TcpListener listener, X509Certificate2 certificate,
        SslProtocols protocol, CancellationToken token)
    {
        try
        {
            using var client = await listener.AcceptTcpClientAsync(token);
            using var ssl = new SslStream(client.GetStream());
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate, EnabledSslProtocols = protocol, AllowTlsResume = false
            }, token);
            try { await ssl.ShutdownAsync().WaitAsync(token); }
            catch (Exception error) when (error is IOException or OperationCanceledException or InvalidOperationException)
            {
                // A close-notify failure does not invalidate completed authentication.
            }
            return (true, null);
        }
        catch (Exception error) when (error is AuthenticationException or IOException or SocketException
            or OperationCanceledException or InvalidOperationException or System.Security.Cryptography.CryptographicException)
        {
            return (false, error);
        }
    }

    private static ClientOffer? ReadOpenSslOffer(string trace)
    {
        var lines = trace.Split('\n');
        int first = Array.FindIndex(lines, line => line.StartsWith(">>>", StringComparison.Ordinal) &&
            line.Contains("ClientHello", StringComparison.Ordinal));
        if (first < 0)
            return null;
        var hex = new System.Text.StringBuilder();
        for (int i = first + 1; i < lines.Length && Regex.IsMatch(lines[i], @"^\s+(?:[a-fA-F0-9]{2}\s*)+$"); i++)
            foreach (var character in lines[i])
                if (!char.IsWhiteSpace(character))
                    hex.Append(character);
        return DecodeHello(Convert.FromHexString(hex.ToString()));
    }

    internal static ClientOffer? DecodeHello(ReadOnlySpan<byte> hello)
    {
        if (hello.Length < 42 || hello[0] != 1)
            return null;
        int length = (hello[1] << 16) | (hello[2] << 8) | hello[3];
        if (length + 4 > hello.Length)
            return null;
        hello = hello[..(length + 4)];
        int offset = 39 + hello[38];
        if (!TakeVector(hello, ref offset, out var suites) || (suites.Length & 1) != 0 || offset >= hello.Length)
            return null;
        offset += 1 + hello[offset];
        if (!TakeVector(hello, ref offset, out var extensions) || offset != hello.Length)
            return null;
        string groups = "", signatures = "", certSignatures = "absent";
        for (int index = 0; index < extensions.Length;)
        {
            if (index + 2 > extensions.Length)
                return null;
            int id = BinaryPrimitives.ReadUInt16BigEndian(extensions[index..]);
            index += 2;
            if (!TakeVector(extensions, ref index, out var extension))
                return null;
            if (id is not (10 or 13 or 50))
                continue;
            int position = 0;
            if (!TakeVector(extension, ref position, out var values) || position != extension.Length || (values.Length & 1) != 0)
                return null;
            switch (id)
            {
                case 10: groups = WireIds(values); break;
                case 13: signatures = WireIds(values); break;
                case 50: certSignatures = WireIds(values); break;
            }
        }
        return new(WireIds(suites), groups, signatures, certSignatures);
    }

    private static bool TakeVector(ReadOnlySpan<byte> source, ref int index, out ReadOnlySpan<byte> vector)
    {
        vector = default;
        if (index + 2 > source.Length)
            return false;
        int length = BinaryPrimitives.ReadUInt16BigEndian(source[index..]);
        index += 2;
        if (index + length > source.Length)
            return false;
        vector = source.Slice(index, length);
        index += length;
        return true;
    }

    private static string WireIds(ReadOnlySpan<byte> vector)
    {
        var ids = new string[vector.Length / 2];
        for (int i = 0; i < ids.Length; i++)
            ids[i] = $"0x{BinaryPrimitives.ReadUInt16BigEndian(vector[(i * 2)..]):X4}";
        return string.Join(',', ids);
    }
}
