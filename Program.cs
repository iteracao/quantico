using Quantico;
using System.ComponentModel;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

if (args is ["--openssl-worker", var workerExecutable, var workerVersion, var workerAlgorithm])
    return await OpenSslWorker.Run(workerExecutable, workerVersion, workerAlgorithm,
        Console.IsInputRedirected ? Console.OpenStandardInput() : null, Console.Out);

if (args is ["--version"] or ["--version", "--full"])
{
    Console.WriteLine(args.Length == 1 ? ReadinessCommand.Identity.BuildLabel : ReadinessCommand.Identity.FullBuildLabel);
    return 0;
}

if (args is ["--license"])
{
    Console.OutputEncoding = System.Text.Encoding.UTF8;
    Console.Write(ProductIdentity.LicenseText);
    return 0;
}

if (args.Length == 0)
    return await ReadinessCommand.Menu();

if (ReadinessCommand.Matches(args[0]))
    return await ReadinessCommand.Run(args);

if (args is ["--export-public", var evidencePath, var reportPath])
    return ReadinessCommand.ExportEvidence(evidencePath, reportPath);

if (args is ["--help"] or ["-h"])
{
    ReadinessCommand.Help();
    Console.WriteLine(ProductIdentity.Description);
    Console.WriteLine($"Developed and maintained by {ProductIdentity.Company} | {ProductIdentity.License} License");
    Console.WriteLine(ProductIdentity.Repository);
    Console.WriteLine("QuantumDiagnostics --license     Show the complete MIT License");
    Console.WriteLine("QuantumDiagnostics --list | [--native] --thumbprint <40-digit certificate thumbprint>");
    Console.WriteLine("QuantumDiagnostics --export-public <evidence-file> <new-report-file>");
    return 0;
}

try
{
    if (!OperatingSystem.IsWindows())
        throw new PlatformNotSupportedException("Windows Schannel is required.");

    using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
    store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
    if (args is ["--list"])
    {
        foreach (var item in store.Certificates)
        {
            using (item)
                Log($"{item.Thumbprint} | key={item.HasPrivateKey} | {item.PublicKey.Oid.Value} | {item.Subject}");
        }
        return 0;
    }

    bool native = args is ["--native", ..];
    if (native)
        args = args[1..];
    if (args is not ["--thumbprint", var input])
        throw new ArgumentException("Use --thumbprint <thumbprint> or --list.");

    var thumbprint = string.Concat(input.Where(c => !char.IsWhiteSpace(c) && c is not '\u200e' and not '\u200f'));
    if (thumbprint.Length != 40 || !thumbprint.All(Uri.IsHexDigit))
        throw new ArgumentException("Expected a 40-digit hexadecimal certificate thumbprint.");

    var matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
    try
    {
        if (matches.Count != 1)
            throw new InvalidOperationException($"Expected one certificate in LocalMachine\\My, found {matches.Count}.");
        var cert = matches[0];
        Log($"{RuntimeInformation.FrameworkDescription} | {RuntimeInformation.OSDescription}");
        Log($"Certificate LocalMachine\\My | Thumbprint={cert.Thumbprint} | PrivateKey={cert.HasPrivateKey}");
        Log($"Subject={cert.Subject} | Issuer={cert.Issuer} | Serial={cert.SerialNumber}");
        Log($"Valid UTC={cert.NotBefore.ToUniversalTime():O} through {cert.NotAfter.ToUniversalTime():O}");
        Log($"Public key={cert.PublicKey.Oid.FriendlyName} ({cert.PublicKey.Oid.Value}) | Certificate signature={cert.SignatureAlgorithm.FriendlyName} ({cert.SignatureAlgorithm.Value})");
        foreach (var extension in cert.Extensions)
        {
            Log($"Extension {extension.Oid?.FriendlyName} ({extension.Oid?.Value}) | Critical={extension.Critical}");
            foreach (var line in extension.Format(true).Split('\n', StringSplitOptions.RemoveEmptyEntries))
                Log($"  {line.Trim()}");
        }

        if (native)
            return NativeDiagnostics.Run(cert, Log);

        if (!cert.HasPrivateKey)
            throw new InvalidOperationException("The selected certificate has no associated private key.");

        await RunServerAsync(cert);
        return 0;
    }
    finally
    {
        foreach (var match in matches)
            match.Dispose();
    }
}
catch (Exception error)
{
    LogException("Startup or listener failure", error);
    return 1;
}

static async Task RunServerAsync(X509Certificate2 certificate)
{
    using var stop = new CancellationTokenSource();
    ConsoleCancelEventHandler onCancel = (_, e) =>
    {
        e.Cancel = true;
        stop.Cancel();
    };
    Console.CancelKeyPress += onCancel;
    var listener = new TcpListener(IPAddress.Loopback, 9443) { ExclusiveAddressUse = true };
    try
    {
        listener.Start();
        Log($"Listening on {listener.LocalEndpoint} | TLS 1.3 only | Ctrl+C to stop");
        var options = new SslServerAuthenticationOptions
        {
            ServerCertificate = certificate,
            EnabledSslProtocols = SslProtocols.Tls13,
            AllowTlsResume = false
        };

        long connectionId = 0;
        while (!stop.IsCancellationRequested)
        {
            using var client = await listener.AcceptTcpClientAsync(stop.Token);
            await DiagnoseAsync(client, options, ++connectionId, stop.Token);
        }
    }
    catch (OperationCanceledException) when (stop.IsCancellationRequested)
    {
    }
    finally
    {
        listener.Stop();
        Console.CancelKeyPress -= onCancel;
    }

    Log("Listener stopped.");
}

static async Task DiagnoseAsync(TcpClient client, SslServerAuthenticationOptions options, long connectionId,
    CancellationToken stopping)
{
    var label = $"Connection {connectionId}";
    Log($"{label} | Accepted {client.Client.RemoteEndPoint}");
    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping);
    deadline.CancelAfter(TimeSpan.FromSeconds(15));
    try
    {
        using var tls = new SslStream(client.GetStream());
        await tls.AuthenticateAsServerAsync(options, deadline.Token);
        var alpn = tls.NegotiatedApplicationProtocol;
        Log($"{label} | Handshake succeeded | Protocol={tls.SslProtocol} | Cipher={tls.NegotiatedCipherSuite} " +
            $"(0x{(ushort)tls.NegotiatedCipherSuite:X4}) | ALPN={(alpn.Protocol.IsEmpty ? "(none)" : alpn.ToString())} " +
            $"| SNI={tls.TargetHostName} | Encrypted={tls.IsEncrypted} | MutualAuth={tls.IsMutuallyAuthenticated} " +
            $"| Local certificate={tls.LocalCertificate?.GetCertHashString()}");
        await tls.ShutdownAsync().WaitAsync(deadline.Token);
    }
    catch (OperationCanceledException) when (stopping.IsCancellationRequested)
    {
        Log($"{label} | Stopped");
    }
    catch (Exception error)
    {
        LogException($"{label} | {(deadline.IsCancellationRequested ? "Timed out" : "TLS failure")}", error);
    }
}

static void Log(string message) => Console.WriteLine($"[{DateTimeOffset.Now:O}] {message}");

static void LogException(string context, Exception error)
{
    Log(context);
    for (Exception? current = error; current is not null; current = current.InnerException)
    {
        var native = current is Win32Exception win32 ? $" | NativeErrorCode=0x{win32.NativeErrorCode:X8}" : "";
        Log($"{current.GetType().FullName} | HRESULT=0x{current.HResult:X8}{native} | {current.Message}");
        if (current.StackTrace is { } stack)
            foreach (var line in stack.Split('\n'))
                Log(line.TrimEnd());
    }
}
