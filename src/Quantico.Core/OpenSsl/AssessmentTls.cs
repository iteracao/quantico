using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

internal sealed record ClientOffer(string Suites, string Groups, string Schemes, string CertificateSchemes, string Protocols);
internal sealed record NegotiatedTls(string? Protocol, string? Suite, string? Group, string? Signature);
internal sealed record ServerResult(bool Success, Exception? Error = null, string? Protocol = null, string? Suite = null);

internal static class AssessmentTls
{
    internal static readonly string[] Groups = ["X25519", "secp256r1", "secp384r1", "X25519MLKEM768"];
    internal static readonly string[] Suites = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"];

    internal static async Task<Finding> Test(string openSsl, X509Certificate2 certificate, string algorithm,
        string origin, string group, string suite, string scheme, CancellationToken token, bool tls12 = false)
        => await Run(openSsl, (listener, cancellation) => Accept(listener, certificate,
            tls12 ? SslProtocols.Tls12 : SslProtocols.Tls13, cancellation),
            algorithm, origin, "Schannel", group, suite, scheme, token, tls12);

    internal static async Task<Finding> Run(string openSsl,
        Func<TcpListener, CancellationToken, Task<ServerResult>>? serve, string algorithm, string origin,
        string serverName, string group, string suite, string scheme, CancellationToken token, bool tls12 = false,
        Version? workerVersion = null, OpenSslWorkerHost? workerHost = null)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));
        using var listener = CreateListener();
        using var capture = new TlsWireCapture();
        OpenSslWorker? worker = null;
        Task? proxy = null;
        Task<ServerResult>? server = null;
        string protocol = tls12 ? "TLS 1.2" : "TLS 1.3";
        if (tls12)
            suite = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        try
        {
            int serverPort;
            if (workerVersion is not null)
            {
                worker = await OpenSslWorker.Start(workerHost ?? throw new InvalidOperationException("The OpenSSL worker host is missing."), openSsl, workerVersion, algorithm, deadline.Token);
                serverPort = worker.Port;
                server = worker.Result(deadline.Token);
            }
            else
            {
                listener.Start();
                serverPort = ((IPEndPoint)listener.LocalEndpoint).Port;
                server = serve!(listener, deadline.Token);
            }
            proxy = capture.Forward(serverPort, deadline.Token);
            string[] mode = tls12 ? ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"] :
                ["-tls1_3", "-ciphersuites", suite];
            var peer = await LocalProcess.Run(openSsl,
                ["s_client", "-connect", $"127.0.0.1:{capture.Port}", "-servername", "localhost", .. mode,
                 "-groups", group, "-sigalgs", scheme, "-brief", "-msg", "-ign_eof", "-no_ticket"],
                deadline.Token, timeoutSeconds: 12);
            if (peer.ExitCode == ProcessOutput.Unavailable || !peer.Output.Contains("ClientHello", StringComparison.Ordinal))
                deadline.Cancel();

            var serverResult = await server;
            deadline.Cancel();
            await proxy;
            string? capturedSuite = capture.CipherSuite;
            var capturedOffer = capture.Offer;
            var offer = ReadOpenSslOffer(peer.Output);
            var observed = ReadNegotiated(peer.Output);
            bool peerConfirmed = peer.Error.Contains("CONNECTION ESTABLISHED", StringComparison.Ordinal) ||
                peer.Output.Contains("CONNECTION ESTABLISHED", StringComparison.Ordinal);
            bool bothFinished = ContainsFinished(peer.Output, "<<<") && ContainsFinished(peer.Output, ">>>");
            bool established = peerConfirmed || bothFinished;
            var status = ClassifyNegotiation(serverResult, established, offer, observed, protocol, suite, group, scheme);
            bool independentAgreement = capturedSuite is not null && capturedSuite == observed.Suite &&
                capturedOffer is not null && capturedOffer == offer;
            if (serverResult.Success && !independentAgreement)
                status = Verdict.INCONCLUSIVE;
            string detail = status switch
            {
                Verdict.PASS => "Both peers completed the handshake. Wire negotiation matches all requested parameters.",
                Verdict.INCOMPATIBLE when !serverResult.Success =>
                    "The server rejected the offered combination. Compare the matched control before attributing the result.",
                Verdict.INCOMPATIBLE => "Completed negotiation differs from the requested parameters.",
                _ => "The peers did not provide complete, consistent handshake evidence."
            };
            if (serverResult.Success && !independentAgreement)
                detail += " The loopback capture and OpenSSL transcript did not corroborate each other.";
            bool trustWarning = peer.Error.Contains("Verification error:", StringComparison.Ordinal) ||
                peer.Error.Contains("verify error:", StringComparison.Ordinal);
            if (trustWarning)
                detail += " OpenSSL reported a chain trust warning for the laboratory certificate.";
            if (peer.Error.Contains("alert number 70", StringComparison.Ordinal) ||
                peer.Error.Contains("alert protocol version", StringComparison.Ordinal))
                detail += " The client received a protocol_version alert.";

            return Result(status, detail) with
            {
                NativeError = serverResult.Error is null or OpenSslFailure ? null : AssessmentRules.ErrorCode(serverResult.Error),
                OpenSslErrorCategory = (serverResult.Error as OpenSslFailure)?.Category,
                OpenSslErrorCodes = (serverResult.Error as OpenSslFailure)?.Codes,
                CapturedCipherSuite = capturedSuite,
                CapturedClientCipherSuites = capturedOffer?.Suites,
                ClientHelloCipherSuites = offer?.Suites, SupportedGroups = offer?.Groups, SignatureAlgorithms = offer?.Schemes,
                SignatureAlgorithmsCert = offer?.CertificateSchemes, AdvertisedProtocols = offer?.Protocols,
                NegotiatedProtocol = observed.Protocol, NegotiatedCipherSuite = observed.Suite,
                NegotiatedGroup = observed.Group, NegotiatedSignature = observed.Signature,
                TrustResult = trustWarning ? "Warning" : "Unverified",
                ServerProtocol = serverResult.Protocol, ServerCipherSuite = serverResult.Suite,
                HandshakeConfirmation = peerConfirmed ? "OpenSSL summary" : bothFinished ? "Both Finished messages" : "Missing"
            };
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            return Result(Verdict.INCONCLUSIVE, "TLS deadline elapsed.") with
            {
                OpenSslErrorCategory = workerVersion is null ? null : "Timeout"
            };
        }
        catch (Exception error) when (workerVersion is not null &&
            error is IOException or System.ComponentModel.Win32Exception)
        {
            var failure = error as OpenSslFailure ?? new OpenSslFailure("WorkerFailure");
            return Result(failure.Category == "RuntimeCompatibility" ? Verdict.PREREQUISITE_MISSING : Verdict.INCONCLUSIVE,
                $"Independent OpenSSL control: {failure.Category}.") with
            {
                OpenSslErrorCategory = failure.Category, OpenSslErrorCodes = failure.Codes
            };
        }
        finally
        {
            deadline.Cancel();
            listener.Stop();
            try
            {
                if (proxy is not null)
                    await proxy;
                if (server is not null)
                    await server;
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested) { }
            finally
            {
                if (worker is not null)
                    await worker.DisposeAsync();
            }
        }

        Finding Result(Verdict status, string message) => new(tls12 ? "TlsProtocol" : "TlsHandshake", status,
            message, algorithm, "Interoperable", origin, group, suite, Protocol: protocol,
            RequestedSignature: scheme, Provider: serverName == "Schannel" ? "Windows CNG" : "OpenSSL",
            TlsClient: "OpenSSL", TlsServer: serverName, TrustContext: "OpenSSL default");
    }

    internal static Verdict ClassifyNegotiation(ServerResult server, bool established, ClientOffer? offer,
        NegotiatedTls actual, string protocol, string suite, string group, string signature)
    {
        if (!server.Success)
        {
            if (server.Error is OpenSslFailure failure)
                return offer is not null && failure.Category == "AlgorithmRejected" ? Verdict.INCOMPATIBLE : Verdict.INCONCLUSIVE;
            return server.Error is null || offer is null ? Verdict.INCONCLUSIVE : AssessmentRules.ForException(server.Error);
        }
        if (!established || offer is null || actual.Protocol is null || actual.Suite is null ||
            actual.Group is null || actual.Signature is null)
            return Verdict.INCONCLUSIVE;
        if (server.Protocol != actual.Protocol || server.Suite != actual.Suite)
            return Verdict.INCONCLUSIVE;

        static bool Contains(string list, string id) => list.Split(',').Contains(id, StringComparer.Ordinal);
        if (!Contains(offer.Protocols, actual.Protocol) || !Contains(offer.Suites, actual.Suite) ||
            !Contains(offer.Groups, actual.Group) || !Contains(offer.Schemes, actual.Signature))
            return Verdict.INCONCLUSIVE;

        return TlsWire.Protocols.GetValueOrDefault(actual.Protocol) == protocol &&
            TlsWire.Ciphers.GetValueOrDefault(actual.Suite) == suite &&
            TlsWire.Groups.GetValueOrDefault(actual.Group) == group &&
            TlsWire.Signatures.GetValueOrDefault(actual.Signature) == signature ? Verdict.PASS : Verdict.INCOMPATIBLE;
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

    private static async Task<ServerResult> Accept(TcpListener listener, X509Certificate2 certificate,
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
            var negotiated = new ServerResult(true, Protocol: ssl.SslProtocol == SslProtocols.Tls13 ? "0x0304" : "0x0303",
                Suite: $"0x{(ushort)ssl.NegotiatedCipherSuite:X4}");
            try { await ssl.ShutdownAsync().WaitAsync(token); }
            catch (Exception error) when (error is IOException or OperationCanceledException or InvalidOperationException)
            {
                // A close-notify failure does not invalidate completed authentication.
            }
            return negotiated;
        }
        catch (Exception error) when (error is AuthenticationException or IOException or SocketException
            or OperationCanceledException or InvalidOperationException or System.Security.Cryptography.CryptographicException)
        {
            return new(false, error);
        }
    }

    private static byte[][] Messages(string trace, string direction, string name)
    {
        var lines = trace.Split('\n');
        var result = new List<byte[]>();
        for (int first = 0; first < lines.Length; first++)
        {
            if (!lines[first].StartsWith(direction, StringComparison.Ordinal) ||
                !lines[first].TrimEnd().EndsWith(", " + name, StringComparison.Ordinal))
                continue;
            var hex = new System.Text.StringBuilder();
            for (int i = first + 1; i < lines.Length && Regex.IsMatch(lines[i], @"^\s+(?:[a-fA-F0-9]{2}\s*)+$"); i++)
                foreach (var character in lines[i])
                    if (!char.IsWhiteSpace(character))
                        hex.Append(character);
            if (hex.Length > 0)
                result.Add(Convert.FromHexString(hex.ToString()));
        }
        return result.ToArray();
    }

    private static ClientOffer? ReadOpenSslOffer(string trace)
    {
        var hello = Messages(trace, ">>>", "ClientHello").LastOrDefault();
        return hello is null ? null : DecodeHello(hello);
    }

    private static bool ContainsFinished(string trace, string direction) =>
        Messages(trace, direction, "Finished").Any(message => MessageBody(message, 20, out var body) && body.Length > 0);

    internal static NegotiatedTls ReadNegotiated(string trace)
    {
        const string RetryRandom = "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C";
        string? protocol = null, suite = null, group = null, signature = null;
        foreach (var bytes in Messages(trace, "<<<", "ServerHello").Reverse())
        {
            if (!MessageBody(bytes, 2, out var hello) || hello.Length < 38 ||
                Convert.ToHexString(hello.Slice(2, 32)) == RetryRandom)
                continue;

            int offset = 35 + hello[34];
            if (offset + 3 > hello.Length)
                continue;
            protocol = WireIds(hello[..2]);
            suite = WireIds(hello.Slice(offset, 2));
            offset += 3;
            if (offset < hello.Length)
            {
                if (!TakeVector(hello, ref offset, out var extensions) || offset != hello.Length)
                    return new(null, null, null, null);
                for (int index = 0; index < extensions.Length;)
                {
                    if (index + 2 > extensions.Length)
                        return new(null, null, null, null);
                    int id = BinaryPrimitives.ReadUInt16BigEndian(extensions[index..]);
                    index += 2;
                    if (!TakeVector(extensions, ref index, out var extension))
                        return new(null, null, null, null);
                    if (id == 43 && extension.Length == 2)
                        protocol = WireIds(extension);
                    if (id == 51 && extension.Length >= 4 &&
                        BinaryPrimitives.ReadUInt16BigEndian(extension[2..]) == extension.Length - 4)
                        group = WireIds(extension[..2]);
                }
            }
            break;
        }

        if (protocol == "0x0304")
        {
            var verify = Messages(trace, "<<<", "CertificateVerify").LastOrDefault();
            if (verify is not null && MessageBody(verify, 15, out var body) && body.Length > 4 &&
                BinaryPrimitives.ReadUInt16BigEndian(body[2..]) == body.Length - 4)
                signature = WireIds(body[..2]);
        }
        else if (protocol == "0x0303")
        {
            var exchange = Messages(trace, "<<<", "ServerKeyExchange").LastOrDefault();
            if (exchange is not null && MessageBody(exchange, 12, out var body) && body.Length >= 8 && body[0] == 3)
            {
                int offset = 4 + body[3];
                if (offset + 4 < body.Length && BinaryPrimitives.ReadUInt16BigEndian(body[(offset + 2)..]) == body.Length - offset - 4)
                {
                    group = WireIds(body.Slice(1, 2));
                    signature = WireIds(body.Slice(offset, 2));
                }
            }
        }
        return new(protocol, suite, group, signature);
    }

    private static bool MessageBody(ReadOnlySpan<byte> message, byte type, out ReadOnlySpan<byte> body)
    {
        body = default;
        if (message.Length < 4 || message[0] != type || ((message[1] << 16) | (message[2] << 8) | message[3]) != message.Length - 4)
            return false;
        body = message[4..];
        return true;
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
        string groups = "", signatures = "", certSignatures = "absent", protocols = WireIds(hello.Slice(4, 2));
        var seen = new HashSet<int>();
        for (int index = 0; index < extensions.Length;)
        {
            if (index + 2 > extensions.Length)
                return null;
            int id = BinaryPrimitives.ReadUInt16BigEndian(extensions[index..]);
            index += 2;
            if (!seen.Add(id) || !TakeVector(extensions, ref index, out var extension))
                return null;
            if (id == 43)
            {
                if (extension.Length < 3 || extension[0] != extension.Length - 1 || (extension[0] & 1) != 0)
                    return null;
                protocols = WireIds(extension[1..]);
            }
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
        return new(WireIds(suites), groups, signatures, certSignatures, protocols);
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
