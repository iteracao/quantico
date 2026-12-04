using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

static void Require(bool expected, string message)
{
    if (!expected)
        throw new InvalidOperationException(message);
}

if (!OperatingSystem.IsWindows())
    return 0;

if (args is ["version"])
{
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
    string app = typeof(AssessmentRules).Assembly.Location;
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
