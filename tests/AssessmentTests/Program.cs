using Quantico;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

static void Require(bool expected, string message)
{
    if (!expected)
        throw new InvalidOperationException(message);
}

var engineAssembly = typeof(AssessmentApplication).Assembly;
Require(engineAssembly != typeof(ReadinessCommand).Assembly, "The CLI and assessment service must be separate assemblies.");
Require(!engineAssembly.GetReferencedAssemblies().Any(assembly =>
    assembly.Name is "QuantumDiagnostics" or "System.Console"),
    "The assessment library must not reference the CLI or system console.");

if (!OperatingSystem.IsWindows())
    return 0;

if (args is ["version"])
{
    if (Environment.GetEnvironmentVariable("QUANTICO_ACCEPTANCE_CANCEL_MARKER") is { } marker)
    {
        File.WriteAllText(marker, Environment.ProcessId.ToString());
        await Task.Delay(TimeSpan.FromSeconds(30));
    }
    Console.WriteLine("OpenSSL 3.4.0 synthetic fixture");
    return 0;
}
if (args is ["interrupt", var leaseDirectory])
{
    // Deliberately leave an open lease and key to simulate an interrupted process.
    var abandoned = new LabKeyLease(leaseDirectory, machine: false);
    using var key = abandoned.Create("RSA");
    Console.WriteLine(abandoned.Name);
    GC.KeepAlive(abandoned);
    return 0;
}

Require(AssessmentRules.ForNative(unchecked((int)0x80090331)) == Verdict.INCOMPATIBLE, "Native handshake classification.");
Require(AssessmentRules.ForNative(unchecked((int)0x80090029)) == Verdict.NOT_SUPPORTED, "Unsupported primitive classification.");
Require(AssessmentRules.ForException(new UnauthorizedAccessException()) == Verdict.ACCESS_DENIED, "Access classification.");
Require(AssessmentRules.ForException(new TimeoutException()) == Verdict.INCONCLUSIVE, "Deadline classification.");
Require(AssessmentTls.DecodeHello([1, 0, 0, 90]) is null, "A truncated ClientHello must be rejected.");
var server = new ServerResult(true, Protocol: "0x0304", Suite: "0x1301");
var offer = new ClientOffer("0x1301", "0x11EC,0x001D", "0x0804", "absent", "0x0304");
var negotiated = new NegotiatedTls("0x0304", "0x1301", "0x11EC", "0x0804");
Verdict Classify(NegotiatedTls actual, bool confirmed = true, ServerResult? result = null) =>
    AssessmentTls.ClassifyNegotiation(result ?? server, confirmed, offer, actual, "TLS 1.3",
        "TLS_AES_128_GCM_SHA256", "X25519MLKEM768", "rsa_pss_rsae_sha256");
Require(Classify(negotiated) == Verdict.PASS, "A complete, matching tuple must pass.");
Require(Classify(negotiated with { Group = null }) == Verdict.INCONCLUSIVE, "Requested group cannot substitute for wire evidence.");
Require(Classify(negotiated, confirmed: false) == Verdict.INCONCLUSIVE, "Missing peer confirmation cannot pass.");
Require(Classify(negotiated, result: new ServerResult(true)) == Verdict.INCONCLUSIVE, "Missing server negotiation metadata cannot pass.");
Require(Classify(negotiated, result: server with { Suite = "0x1302" }) == Verdict.INCONCLUSIVE, "Conflicting server evidence cannot pass.");
Require(Classify(negotiated with { Group = "0x001D" }) == Verdict.INCOMPATIBLE, "A verified different group is a mismatch.");
Require(Classify(negotiated, result: new(false, new OpenSslFailure("AlgorithmRejected", "0x0A0000C1"))) ==
    Verdict.INCOMPATIBLE, "A known OpenSSL negotiation rejection must remain distinct from worker failure.");
var unsafeError = new OpenSslFailure("file: sensitive details", "0x0A0000C1,C:\\secret");
Require(unsafeError.Category == "WorkerExit" && unsafeError.Codes is null &&
    Classify(negotiated, result: new(false, unsafeError)) == Verdict.INCONCLUSIVE,
    "Worker failures must not disclose unrecognized error text.");
const string retryRandom = "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C";
static string Message(string name, byte type, byte[] body) =>
    $"<<< TLS, Handshake, {name}\n    " +
    string.Join(' ', new byte[] { type, 0, (byte)(body.Length >> 8), (byte)body.Length }
        .Concat(body).Select(value => $"{value:x2}")) + "\n";
byte[] greeting = [3, 3, .. new byte[32], 0, 0x13, 1, 0, 0, 15, 0, 43, 0, 2, 3, 4,
    0, 51, 0, 5, 0x11, 0xEC, 0, 1, 7];
byte[] retry = [.. greeting];
Convert.FromHexString(retryRandom).CopyTo(retry, 2);
static byte[] Record(byte[] payload) => [22, 3, 3, (byte)(payload.Length >> 8), (byte)payload.Length, .. payload];
byte[] greetingMessage = [2, 0, 0, (byte)greeting.Length, .. greeting];
byte[] retryMessage = [2, 0, 0, (byte)retry.Length, .. retry];
Require(TlsWireCapture.DecodeServerCipher([.. Record(retryMessage), .. Record(greetingMessage[..11]),
    .. Record(greetingMessage[11..])]) == "0x1301", "Independent record decoding must join fragments and skip retries.");
Require(TlsWireCapture.DecodeServerCipher(Record(greetingMessage[..11])) is null,
    "A truncated record capture must not infer the cipher.");
var trace = Message("ServerHello", 2, retry) + Message("ServerHello", 2, greeting) +
    Message("CertificateVerify", 15, [8, 4, 0, 1, 2]);
Require(AssessmentTls.ReadNegotiated(trace) == negotiated, "ServerHello, retry handling, or CertificateVerify decoding changed.");
Require(AssessmentTls.ReadNegotiated(Message("ServerHello", 2, retry)).Group is null, "HelloRetryRequest is not a negotiated group.");
Require(AssessmentTls.ReadNegotiated(Message("ServerHello", 2, greeting) +
    Message("CertificateVerify", 15, [8, 4, 0, 2, 2])).Signature is null, "Invalid CertificateVerify must be rejected.");
byte[] legacyHello = [3, 3, .. new byte[32], 0, 0xC0, 0x2F, 0];
var legacy = AssessmentTls.ReadNegotiated(Message("ServerHello", 2, legacyHello) +
    Message("ServerKeyExchange", 12, [3, 0, 0x1D, 1, 7, 8, 4, 0, 1, 2]));
Require(legacy == new NegotiatedTls("0x0303", "0xC02F", "0x001D", "0x0804"), "TLS 1.2 ECDHE evidence was not decoded.");

var menuCalls = new List<string>();
Require(await ReadinessCommand.MenuLoop(new StringReader("1\n8\n9\n4\n0\n"),
    args => { menuCalls.Add(args[0]); return Task.FromResult(3); },
    sanitized => menuCalls.Add(sanitized ? "sanitized" : "local")) == 0 &&
    menuCalls.SequenceEqual(["doctor", "local", "sanitized", "report"]), "Menu must continue after each operation.");

var root = Path.Combine(Path.GetTempPath(), "quantico-assessment-test-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    var manifest = Path.Combine(root, "leases");
    string keyName;
    using (var lease = new LabKeyLease(manifest, machine: false))
    {
        keyName = lease.Name;
        using var key = lease.Create("RSA");
        using var certificate = LabCertificates.CreateWindows(key, "RSA", lease.Name);
        Require(certificate.HasPrivateKey && certificate.GetNameInfo(
            System.Security.Cryptography.X509Certificates.X509NameType.DnsName, false) == "localhost", "Laboratory certificate.");
        Require(certificate.NotAfter.ToUniversalTime() <= DateTime.UtcNow.AddDays(1).AddMinutes(1), "Certificate validity.");
        Require((key.ExportPolicy & CngExportPolicies.AllowPlaintextExport) == 0, "Plaintext-exportable lab key.");
        Require(LabKeyLease.Recover(manifest) == (0, 1), "Cleanup must leave a live lease alone.");
    }
    Require(!CngKey.Exists(keyName), "Normal lifecycle did not delete the lab key.");
    Require(!Directory.EnumerateFiles(manifest).Any(), "Normal lifecycle left a lease.");

    string executable = Path.Combine(AppContext.BaseDirectory, "Quantico.AssessmentTests.exe");
    var interrupted = await LocalProcess.Run(executable, ["interrupt", manifest], CancellationToken.None);
    Require(interrupted.ExitCode == 0 && CngKey.Exists(interrupted.Output.Trim()), "Interrupted fixture did not create its key.");
    var unrelated = Path.Combine(manifest, "unrelated.txt");
    File.WriteAllText(unrelated, "leave this alone");
    Require(LabKeyLease.Recover(manifest) == (1, 0), "Interrupted lease recovery did not remove the key.");
    Require(File.Exists(unrelated) && !CngKey.Exists(interrupted.Output.Trim()), "Recovery scope or deletion.");

    string foreignName = "QUANTICO-lab-" + Guid.NewGuid().ToString("N");
    string forged = Path.Combine(manifest, foreignName + ".lease");
    using (var foreign = CngKey.Create(CngAlgorithm.Rsa, foreignName))
    {
        try
        {
            File.WriteAllText(forged, "QUANTICO key lease v1:user");
            Require(LabKeyLease.Recover(manifest) == (0, 1) && CngKey.Exists(foreignName),
                "A matching filename without the key ownership marker must be retained.");
        }
        finally
        {
            foreign.Delete();
        }
    }

    var fake = Path.Combine(root, "peer");
    Directory.CreateDirectory(fake);
    foreach (var file in Directory.EnumerateFiles(AppContext.BaseDirectory))
        File.Copy(file, Path.Combine(fake, Path.GetFileName(file)));
    string fakeOpenSsl = Path.Combine(fake, "openssl.exe");
    File.Move(Path.Combine(fake, Path.GetFileName(executable)), fakeOpenSsl);
    var old = new Prerequisites();
    await old.Inspect(fakeOpenSsl, CancellationToken.None);
    Require(old.Findings.Any(item => item.Test == "OpenSSL" && item.Status == Verdict.INCOMPATIBLE), "Old peer classification.");
    var absent = new Prerequisites();
    await absent.Inspect(Path.Combine(root, "missing", "openssl.exe"), CancellationToken.None);
    Require(absent.Findings.Any(item => item.Test == "OpenSSL" && item.Status == Verdict.PREREQUISITE_MISSING), "Missing peer classification.");
    Require(absent.Findings.Any(item => item.Test == "Loopback" && item.Status == Verdict.PASS), "Missing peer blocked independent test.");

    var dotnet = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
    string app = typeof(ReadinessCommand).Assembly.Location;
    string config = Path.Combine(AppContext.BaseDirectory, "Quantico.AssessmentTests.runtimeconfig.json");
    async Task<ProcessOutput> Invoke(params string[] input) => await LocalProcess.Run(dotnet,
        ["exec", "--runtimeconfig", config, app, .. input, "--data-dir", root], CancellationToken.None);

    Require((await Invoke("assess", "--quick", "--full")).ExitCode == 2, "Conflicting modes were accepted.");
    Require((await Invoke("assess", "--machine-keys")).ExitCode == 2, "Unauthorized machine-key request was accepted.");
    Require((await Invoke("setup")).ExitCode == 2, "Unattended setup without consent was accepted.");
    Require((await Invoke("setup", "--yes", "--openssl", fakeOpenSsl)).ExitCode == 0, "Authorized setup failed.");
    Require((await Invoke("assess", "--quick", "--openssl", Path.Combine(root, "missing", "openssl.exe"))).ExitCode == 0,
        "An optional dependency prevented quick assessment.");
    var exportPath = Path.Combine(root, "public.json");
    Require((await Invoke("export", "--output", exportPath)).ExitCode == 0, "Assessment report export failed.");
    using var report = JsonDocument.Parse(File.ReadAllText(exportPath));
    Require(report.RootElement.GetArrayLength() > 0 && !report.RootElement[0].TryGetProperty("Detail", out _), "Private report fields leaked.");
    Require((await Invoke("report")).ExitCode == 0, "Latest assessment display failed.");
    var published = Directory.GetFiles(Path.Combine(root, "public-reports"), "*.html").Single();
    var firstRun = Directory.GetDirectories(Path.Combine(root, "local-evidence")).Single();
    var localHtml = File.ReadAllText(Path.Combine(firstRun, "assessment.html"));
    var publicHtml = File.ReadAllText(published);
    Require(!File.Exists(Path.Combine(firstRun, "matrix.csv")), "Quick assessment wrote an empty matrix.");
    Require(localHtml.Contains("StartedUtc") && !publicHtml.Contains("StartedUtc") && publicHtml.Contains("ReportId"),
        "Dashboard timing and identifier privacy differ from the documented boundary.");
    Require(publicHtml.Contains("Executive summary") && publicHtml.Contains("Cryptographic readiness") &&
        publicHtml.Contains("data-filter") && publicHtml.Contains("aria-sort") && !publicHtml.Contains("<script src"),
        "Offline dashboard sections or interactions are missing.");
    var firstJson = File.ReadAllBytes(Path.Combine(firstRun, "assessment.json"));
    Require((await Invoke("assess", "--quick", "--openssl", Path.Combine(root, "missing", "openssl.exe"))).ExitCode == 0 &&
        Directory.GetDirectories(Path.Combine(root, "local-evidence")).Length == 2 &&
        firstJson.SequenceEqual(File.ReadAllBytes(Path.Combine(firstRun, "assessment.json"))), "Repeated run changed previous evidence.");

    var service = new AssessmentApplication(ApplicationIdentity.FromAssembly(typeof(ReadinessCommand).Assembly));
    string apiRoot = Path.Combine(root, "shared-api");
    string missingPeer = Path.Combine(root, "missing", "openssl.exe");
    var workspace = new AssessmentWorkspace(apiRoot, missingPeer);
    var events = new List<AssessmentProgress>();
    var progress = new RecordingProgress(events);
    var refused = await service.InitializeWorkspaceAsync(workspace, requestAuthorization: (request, _) =>
    {
        Require(request == new AuthorizationRequest(AuthorizationOperation.InitializeWorkspace, apiRoot),
            "The host must receive a typed consent request for the intended workspace.");
        return ValueTask.FromResult(false);
    });
    Require(refused.Status == AssessmentStatus.AuthorizationRequired && !Directory.Exists(apiRoot),
        "Refusing authorization through the public API must leave the workspace untouched.");
    var machine = await service.AssessAsync(new(workspace, AssessmentMode.Full, LaboratoryKeyScope.Machine));
    Require(machine.Status == AssessmentStatus.AuthorizationRequired && !Directory.Exists(apiRoot),
        "Machine keys must require explicit consent through the public API.");
    var quick = await service.AssessAsync(new(workspace, AssessmentMode.Quick), progress);
    Require(quick.Status == AssessmentStatus.Success && quick.Report is { TlsMatrixPath: null, SanitizedHtmlPath: not null } &&
        quick.Findings.Any(item => item.Test == "AssessmentMode" && item.Status == Verdict.SKIPPED),
        "A direct host must receive structured quick results and report paths.");
    Require(events.Where(item => item.Kind == AssessmentProgressKind.StageStarted).Select(item => item.Stage)
        .SequenceEqual([AssessmentStage.Discovery, AssessmentStage.Probes, AssessmentStage.Reporting]) &&
        events.Any(item => item.Finding is { Test: "OpenSSL", Status: Verdict.PREREQUISITE_MISSING }),
        "A direct host must receive stage and prerequisite notifications without parsing the CLI.");
    var saved = service.Reports.History(apiRoot).Single();
    Require(saved == quick.Report && service.Reports.Read(saved).Findings.Skip(1).SequenceEqual(quick.Findings),
        "Report discovery and structured history reads must agree with the completed result.");
    string apiExport = Path.Combine(apiRoot, "share.json");
    var publicResult = service.Reports.ExportLatest(apiRoot, apiExport);
    Require(publicResult is { Status: ExportStatus.Success, RecordCount: > 0 } &&
        service.Reports.ExportLatest(apiRoot, apiExport).Status == ExportStatus.Blocked,
        "Direct export must reuse the fail-closed sanitizer and preserve an existing destination.");
    Require(service.Recover(workspace) == new RecoveryResult(AssessmentStatus.Success, 0, 0),
        "Direct recovery should return counts without changing assessment evidence.");
    var nativeWorkspace = workspace with { OpenSslEnabled = false };
    foreach (var mode in new[] { AssessmentMode.Quick, AssessmentMode.Full })
    {
        var native = await service.AssessAsync(new(nativeWorkspace, mode));
        Require(native.Report is { LocalHtmlPath: not null, SanitizedHtmlPath: not null },
            "Native-only assessment must produce local and sanitized dashboards.");
        var persisted = service.Reports.Read(native.Report!);
        Require(persisted.Findings[0] is { ExecutionMode: "Native only", RunCompletion: "Finished" } &&
            persisted.Findings[0].RunMode == mode.ToString(), "Run context must be persisted without changing probe records.");
        var peerFindings = native.Findings.Where(item => item.Test == "OpenSSL" ||
            item.TlsClient == "OpenSSL" || item.Origin == "OpenSSL").ToArray();
        Require(peerFindings.Single(item => item.Test == "OpenSSL").Status == Verdict.SKIPPED &&
            peerFindings.All(item => item.Status == Verdict.SKIPPED) &&
            (mode == AssessmentMode.Quick || peerFindings.Any(item => item.Test == "OpenSslControl")),
            "Native-only mode must skip discovery and all OpenSSL-dependent profiles.");
        foreach (var htmlPath in new[] { native.Report!.LocalHtmlPath!, native.Report.SanitizedHtmlPath! })
        {
            string html = File.ReadAllText(htmlPath);
            if (htmlPath == native.Report.SanitizedHtmlPath)
                Require(!html.Contains(native.Report.Id) && !html.Contains(persisted.Findings[0].StartedUtc!),
                    "Public context must omit the local assessment identifier and exact start time.");
            Require(html.Contains("Recorded observations") && html.Contains("TLS cases") &&
                html.Contains("RunCompletion") && html.Contains("Native only") &&
                html.Contains(service.Identity.Version, StringComparison.Ordinal),
                "HTML must preserve sanitized run context and recorded coverage.");
            Require(html.Contains("Native-only assessment. OpenSSL discovery and OpenSSL-dependent tests were skipped."),
                "Both dashboards must explain that OpenSSL was intentionally skipped.");
        }
    }

    using var alreadyCancelled = new CancellationTokenSource();
    alreadyCancelled.Cancel();
    try
    {
        await service.DiagnoseAsync(workspace, cancellationToken: alreadyCancelled.Token);
        throw new InvalidOperationException("The shared service did not observe cancellation.");
    }
    catch (OperationCanceledException) when (alreadyCancelled.IsCancellationRequested) { }

    using (WorkspaceOperation.Open(root))
    {
        Require((await Invoke("assess", "--quick")).ExitCode == 3 && (await Invoke("cleanup")).ExitCode == 3,
            "The CLI must reject assessment and cleanup while another process owns the workspace.");
        Require(Directory.GetDirectories(Path.Combine(root, "local-evidence")).Length == 2,
            "A conflicting operation must not write evidence.");
    }

    var blocked = Path.Combine(root, "blocked");
    Directory.CreateDirectory(blocked);
    File.WriteAllText(Path.Combine(blocked, "public-reports"), "Synthetic output obstruction");
    var failedExport = await LocalProcess.Run(dotnet, ["exec", "--runtimeconfig", config, app, "assess", "--quick",
        "--openssl", Path.Combine(root, "missing", "openssl.exe"), "--data-dir", blocked], CancellationToken.None);
    Require(failedExport.ExitCode == 4 &&
        Directory.GetFiles(Path.Combine(blocked, "local-evidence"), "assessment.json", SearchOption.AllDirectories).Length == 1,
        "Automatic export failure must return 4 and retain local evidence.");

    var metadata = new Dictionary<string, string> { ["Test"] = "AssessmentMetadata", ["DurationMs"] = "2500" };
    var findings = new Dictionary<string, string>
    {
        ["Test"] = "TlsHandshake", ["Status"] = "INCONCLUSIVE", ["Recovery"] = "Recovered",
        ["Algorithm"] = "RSA", ["Level"] = "Interoperable", ["Group"] = "X25519MLKEM768",
        ["NegotiatedGroup"] = "0x11EC", ["NativeError"] = "0x80090331", ["Detail"] = "<script>fixture()</script>"
    };
    var rendered = AssessmentDashboard.Render([metadata, findings], sanitized: false);
    Require(rendered.Contains("X25519MLKEM768 (0x11EC)") && rendered.Contains("SEC_E_ALGORITHM_MISMATCH") &&
        rendered.Contains("Recovered") && rendered.Contains("&lt;script&gt;fixture()&lt;/script&gt;") &&
        !rendered.Contains("<script>fixture()"), "Dashboard lost structured wire evidence or accepted executable markup.");

    var cancellationTime = System.Diagnostics.Stopwatch.StartNew();
    using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(400));
    try
    {
        await LocalProcess.Run(Prerequisites.PowerShell, ["-NoProfile", "-Command", "Start-Sleep -Seconds 30"], cancel.Token);
        throw new InvalidOperationException("Cancellation was ignored.");
    }
    catch (OperationCanceledException) when (cancel.IsCancellationRequested)
    {
        Require(cancellationTime.Elapsed < TimeSpan.FromSeconds(10), "Cancellation did not terminate the local child promptly.");
    }

    Console.WriteLine($"Assessment tests passed on {RuntimeInformation.OSArchitecture}.");
}
finally
{
    LabKeyLease.Recover(Path.Combine(root, "leases"));
    Directory.Delete(root, recursive: true);
}
return 0;

sealed class RecordingProgress(List<AssessmentProgress> events) : IProgress<AssessmentProgress>
{
    public void Report(AssessmentProgress value) => events.Add(value);
}
