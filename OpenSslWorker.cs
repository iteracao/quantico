using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;

internal sealed class OpenSslWorker : IAsyncDisposable
{
    private readonly Process process;
    internal int Port { get; private set; }

    private OpenSslWorker(Process process) => this.process = process;

    internal static async Task<OpenSslWorker> Start(string executable, Version version, string algorithm, CancellationToken token)
    {
        string host = Environment.ProcessPath!;
        var start = new ProcessStartInfo(host)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        if (Path.GetFileNameWithoutExtension(host).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
        foreach (var argument in new[] { "--openssl-worker", executable, version.ToString(), algorithm })
            start.ArgumentList.Add(argument);
        var process = Process.Start(start) ?? throw new IOException("OpenSSL worker did not start.");
        var worker = new OpenSslWorker(process);
        _ = process.StandardError.BaseStream.CopyToAsync(Stream.Null);
        try
        {
            var ready = await worker.Read(token);
            if (ready.Port is not (> 0 and <= 65535))
                throw new OpenSslFailure(ready.Category ?? "WorkerExit", ready.Codes);
            worker.Port = ready.Port;
            return worker;
        }
        catch
        {
            await worker.DisposeAsync();
            throw;
        }
    }

    internal async Task<ServerResult> Result(CancellationToken token)
    {
        Message message;
        try { message = await Read(token); }
        catch (IOException) { message = new(Category: "WorkerExit"); }
        await process.WaitForExitAsync(token);
        return message.Success && process.ExitCode == 0 &&
            message.Protocol == "0x0304" && IsWireId(message.Suite)
            ? new(true, Protocol: message.Protocol, Suite: message.Suite)
            : new(false, new OpenSslFailure(message.Category ?? "WorkerExit", message.Codes));
    }

    private async Task<Message> Read(CancellationToken token)
    {
        // The worker writes fixed-size protocol records. Bound reads even on native failure.
        char[] buffer = new char[512];
        for (int length = 0; length < buffer.Length; length++)
        {
            if (await process.StandardOutput.ReadAsync(buffer.AsMemory(length, 1), token) == 0)
                break;
            if (buffer[length] != '\n')
                continue;
            try
            {
                var result = JsonSerializer.Deserialize<Message>(buffer.AsSpan(0, length));
                if (result is not null)
                    return result;
            }
            catch (JsonException) { }
            break;
        }
        return new(Category: "WorkerExit");
    }

    private static bool IsWireId(string? value) => value is not null && Regex.IsMatch(value, @"\A0x[0-9A-F]{4}\z");

    public async ValueTask DisposeAsync()
    {
        using (process)
        {
            if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) when (process.HasExited) { }
                catch (System.ComponentModel.Win32Exception) when (!process.HasExited)
                {
                    process.StandardInput.Close();
                }
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3));
            }
        }
    }

    internal static async Task<int> Run(string executable, string version, string algorithm)
    {
        if (!OperatingSystem.IsWindows() || !Version.TryParse(version, out var expected) ||
            algorithm is not ("RSA" or "ECDSA" or "ML-DSA-65") || !Console.IsInputRedirected)
            return 2;
        _ = Task.Run(() =>
        {
            _ = Console.OpenStandardInput().ReadByte();
            Environment.Exit(130);
        });
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            using var server = new OpenSslControl(executable, expected);
            await server.LoadIdentity(executable, algorithm, deadline.Token);
            using var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
            listener.Start();
            Send(new(Port: ((IPEndPoint)listener.LocalEndpoint).Port));
            var result = await server.Serve(listener, deadline.Token);
            if (result.Success)
                Send(new(Success: true, Protocol: result.Protocol, Suite: result.Suite));
            else
                Send(Failure(result.Error));
            return result.Success ? 0 : 1;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            Send(Failure(error));
            return 1;
        }
    }

    private static Message Failure(Exception? error) => error switch
    {
        OpenSslFailure failure => new(Category: failure.Category, Codes: failure.Codes),
        DllNotFoundException or EntryPointNotFoundException or BadImageFormatException => new(Category: "RuntimeCompatibility"),
        OperationCanceledException => new(Category: "Timeout"),
        _ => new(Category: "WorkerFailure")
    };

    private static void Send(Message message) => Console.WriteLine(JsonSerializer.Serialize(message));

    private sealed record Message(int Port = 0, bool Success = false, string? Protocol = null,
        string? Suite = null, string? Category = null, string? Codes = null);
}

internal sealed class OpenSslFailure(string category, string? codes = null) : IOException("OpenSSL control failed.")
{
    internal string Category { get; } = category switch
    {
        "RuntimeCompatibility" or "Context" or "Identity" or "Socket" or "TlsProtocol" or "PeerClosed" or
        "Timeout" or "WorkerFailure" or "AlgorithmRejected" => category,
        _ => "WorkerExit"
    };
    internal string? Codes { get; } = codes is not null &&
        Regex.IsMatch(codes, @"\A0x[0-9A-F]{8}(?:,0x[0-9A-F]{8}){0,7}\z") ? codes : null;
}
