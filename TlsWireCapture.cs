using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

// Independently capture the server's plaintext TLS records before forwarding them.
internal sealed class TlsWireCapture : IDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
    private readonly MemoryStream serverRecords = new();
    private readonly MemoryStream clientRecords = new();
    private const int CaptureLimit = 65536;

    internal TlsWireCapture() => listener.Start();
    internal int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

    internal async Task Forward(int serverPort, CancellationToken token)
    {
        try
        {
            using var client = await listener.AcceptTcpClientAsync(token);
            using var server = new TcpClient();
            await server.ConnectAsync(IPAddress.Loopback, serverPort, token);
            using var forwarding = CancellationTokenSource.CreateLinkedTokenSource(token);
            var down = Copy(server, client, serverRecords, forwarding);
            var up = Copy(client, server, clientRecords, forwarding);
            await Task.WhenAll(down, up);
        }
        catch (Exception error) when (error is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
    }

    private static async Task Copy(TcpClient from, TcpClient to, MemoryStream records, CancellationTokenSource forwarding)
    {
        try
        {
            var source = from.GetStream();
            var destination = to.GetStream();
            byte[] buffer = new byte[16384];
            int length;
            while ((length = await source.ReadAsync(buffer, forwarding.Token)) != 0)
            {
                int count = Math.Min(length, CaptureLimit - (int)records.Length);
                records.Write(buffer, 0, count);
                await destination.WriteAsync(buffer.AsMemory(0, length), forwarding.Token);
            }
            to.Client.Shutdown(SocketShutdown.Send);
        }
        catch (Exception error) when (error is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
            forwarding.Cancel();
        }
    }

    internal string? CipherSuite => DecodeServerCipher(serverRecords.ToArray());
    internal ClientOffer? Offer
    {
        get
        {
            ClientOffer? offer = null;
            foreach (var message in Handshakes(clientRecords.ToArray()))
                if (message[0] == 1)
                    offer = AssessmentTls.DecodeHello(message);
            return offer;
        }
    }

    private static List<byte[]> Handshakes(ReadOnlySpan<byte> capture)
    {
        using var handshake = new MemoryStream();
        while (capture.Length >= 5)
        {
            int length = BinaryPrimitives.ReadUInt16BigEndian(capture[3..]);
            if (length > capture.Length - 5)
                break;
            if (capture[0] == 22)
                handshake.Write(capture.Slice(5, length));
            if (capture[0] == 23)
                break;
            capture = capture[(5 + length)..];
        }
        var result = new List<byte[]>();
        var messages = handshake.ToArray().AsSpan();
        while (messages.Length >= 4)
        {
            int length = messages[1] * 65536 + messages[2] * 256 + messages[3];
            if (length > messages.Length - 4)
                break;
            result.Add(messages[..(4 + length)].ToArray());
            messages = messages[(4 + length)..];
        }
        return result;
    }

    internal static string? DecodeServerCipher(ReadOnlySpan<byte> capture)
    {
        foreach (var message in Handshakes(capture))
        {
            var body = message.AsSpan(4);
            if (message[0] == 2 && body.Length >= 38 &&
                !body.Slice(2, 32).SequenceEqual(Convert.FromHexString("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")))
            {
                int suite = 35 + body[34];
                if (suite + 3 <= body.Length)
                    return $"0x{BinaryPrimitives.ReadUInt16BigEndian(body[suite..]):X4}";
            }
        }
        return null;
    }

    public void Dispose()
    {
        listener.Stop();
        serverRecords.Dispose();
        clientRecords.Dispose();
    }
}
