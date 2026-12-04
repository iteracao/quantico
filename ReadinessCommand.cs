using System.Runtime.Versioning;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

internal sealed record ReadinessOptions(string Command, string DataDirectory, bool Quick, bool Yes, bool Machine,
    string? OpenSsl, string? Output)
{
    internal static ReadinessOptions Parse(string[] args)
    {
        string command = args[0];
        string? executable = null, output = null, directory = null;
        bool quick = false, full = false, yes = false, machine = false;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 1; i < args.Length; i++)
        {
            string flag = args[i];
            if (!seen.Add(flag))
                throw new ArgumentException("Repeated option.");
            switch (flag)
            {
                case "--quick": quick = true; break;
                case "--full": full = true; break;
                case "--yes": yes = true; break;
                case "--machine-keys": machine = true; break;
                case "--openssl": executable = Value(args, ref i); break;
                case "--output": output = Value(args, ref i); break;
                case "--data-dir": directory = Value(args, ref i); break;
                default: throw new ArgumentException("Unknown option. Run quantico --help.");
            }
        }

        if (quick && full || (quick || full || machine) && command != "assess" ||
            machine && (!full || !yes) || yes && command != "setup" && !machine ||
            output is not null && command != "export" ||
            executable is not null && command is not ("doctor" or "setup" or "assess"))
            throw new ArgumentException("Incompatible options. Machine keys require assess --full --machine-keys --yes.");

        return new(command, Path.GetFullPath(directory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "QUANTICO")),
            quick, yes, machine, executable, output);
    }

    private static string Value(string[] args, ref int index)
    {
        if (++index >= args.Length || string.IsNullOrWhiteSpace(args[index]) ||
            args[index].StartsWith("--", StringComparison.Ordinal))
            throw new ArgumentException("Option requires a value.");
        return args[index];
    }
}

internal static class ReadinessCommand
{
    internal static bool Matches(string? name) => name is "doctor" or "setup" or "assess" or "report" or "export" or "cleanup";

    internal static void Help()
    {
        Console.WriteLine("""
            QUANTICO | Post-Quantum Readiness Assessment
              quantico doctor [--openssl FILE]       Check prerequisites without creating keys
              quantico setup [--yes]                 Prepare a local workspace with consent
              quantico assess [--quick | --full]     Run assessment (default: full)
              quantico report                        Display the latest assessment
              quantico export [--output FILE]        Create a sanitized local report
              quantico cleanup                       Recover tracked laboratory keys
              quantico --help                        Show this help
            Use --data-dir DIRECTORY to select a separate local workspace.
            Optional: assess --full --machine-keys --yes uses elevated temporary machine keys.
            Existing --list, --thumbprint and --native probes remain available.
            """);
    }

    internal static async Task<int> Menu()
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected)
        {
            Help();
            return 0;
        }

        Console.WriteLine("QUANTICO | 1 Doctor   2 Quick assessment   3 Full assessment   4 Latest report   5 Setup   6 Export   7 Cleanup   0 Exit");
        Console.Write("Select an option: ");
        string[] selection = Console.ReadLine() switch
        {
            "1" => ["doctor"], "2" => ["assess", "--quick"], "3" => ["assess", "--full"], "4" => ["report"],
            "5" => ["setup"], "6" => ["export"], "7" => ["cleanup"], "0" or null => [],
            _ => ["invalid"]
        };
        return selection.Length == 0 ? 0 : await Run(selection);
    }

    internal static async Task<int> Run(string[] args)
    {
        try
        {
            if (!Matches(args[0]))
                throw new ArgumentException("Unknown menu option.");
            var options = ReadinessOptions.Parse(args);
            if (options.Command is "report" or "export")
                return options.Command == "report" ? AssessmentReports.Display(options.DataDirectory) :
                    AssessmentReports.Export(options.DataDirectory, options.Output);

            if (!OperatingSystem.IsWindows())
            {
                Console.Error.WriteLine("Windows is required for the native assessment. The report and export commands can run independently.");
                return 3;
            }

            using var cancel = new CancellationTokenSource();
            ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; cancel.Cancel(); };
            Console.CancelKeyPress += handler;
            try { return await RunWindows(options, cancel.Token); }
            finally { Console.CancelKeyPress -= handler; }
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("Assessment interrupted. Run cleanup if a laboratory key lease remains.");
            return 130;
        }
        catch (ArgumentException error)
        {
            Console.Error.WriteLine(error.GetType() == typeof(ArgumentException) && error.ParamName is null ? error.Message :
                "Invalid command argument.");
            return 2;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
        {
            Console.Error.WriteLine("Unable to use the assessment workspace. Check permissions, file format, and disk space.");
            return 3;
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task<int> RunWindows(ReadinessOptions options, CancellationToken token)
    {
        string manifest = Path.Combine(options.DataDirectory, "key-leases");
        if (options.Command == "cleanup")
        {
            var (removed, retained) = LabKeyLease.Recover(manifest);
            Console.WriteLine($"Laboratory leases removed: {removed}. Retained: {retained}. Assessment evidence is untouched.");
            return retained == 0 ? 0 : 3;
        }

        Console.WriteLine("Stage 1 | Checking system and dependencies");
        var checks = new Prerequisites();
        await checks.Inspect(options.OpenSsl, token);
        var storage = CheckStorage(options.DataDirectory);
        checks.Findings.Add(storage);
        var runner = new ReadinessEngine(checks, manifest, options.Machine);
        runner.Discover();
        foreach (var item in checks.Findings.Where(item => item.Test is "System" or "Runtime" or "OpenSSL" or
            "Loopback" or "Identity" or "Storage" or "CertificateStore" or "Provider"))
            Console.WriteLine($"  [{item.Status}] {item.Test}: {item.Detail}");

        if (options.Command == "doctor")
            return storage.Status != Verdict.PASS || !checks.Loopback || !checks.OpenSsl.Compatible ? 3 : 0;
        if (options.Command == "setup")
        {
            if (!options.Yes)
            {
                if (Console.IsInputRedirected)
                {
                    Console.Error.WriteLine("Use setup --yes to authorize workspace creation in unattended mode.");
                    return 2;
                }
                Console.Write("Create a local QUANTICO workspace? [y/N] ");
                if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase))
                    return 2;
            }
            if (storage.Status != Verdict.PASS)
                return 3;
            Directory.CreateDirectory(options.DataDirectory);
            Console.WriteLine("Local workspace ready. OpenSSL installation, if needed, is a separate user action.");
            return 0;
        }
        bool keyScopeAvailable = !options.Machine || checks.Role == "Elevated";
        bool workspaceAvailable = storage.Status == Verdict.PASS;
        if (!keyScopeAvailable)
            checks.Findings.Add(new("KeyGeneration", Verdict.ACCESS_DENIED,
                "Temporary machine keys require an elevated session. Rerun elevated or omit --machine-keys."));

        Console.WriteLine("Stage 2 | " + (options.Quick ? "Read-only capability assessment" : "Laboratory cryptographic and TLS tests"));
        if (options.Quick)
            checks.Findings.Add(new("AssessmentMode", Verdict.SKIPPED, "Quick mode does not generate keys or negotiate laboratory handshakes."));
        else
            await runner.RunFull(workspaceAvailable && keyScopeAvailable, token);

        if (!workspaceAvailable)
        {
            AssessmentReports.Summarize(checks.Findings);
            Console.Error.WriteLine("Reports require a writable local workspace. Use --data-dir.");
            return 3;
        }

        Console.WriteLine("Stage 3 | Writing local and sanitized reports");
        string directory = AssessmentReports.Write(options.DataDirectory, checks.Findings);
        AssessmentReports.Summarize(checks.Findings);
        Console.WriteLine($"Report directory: {directory}");
        return !options.Quick && (!checks.OpenSsl.Compatible || !checks.Loopback || !keyScopeAvailable) ? 3 :
            checks.Findings.Any(item => item.Status is Verdict.FAIL or Verdict.INCOMPATIBLE or Verdict.ACCESS_DENIED) ? 1 : 0;
    }

    private static Finding CheckStorage(string path)
    {
        try
        {
            if (File.Exists(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
                throw new IOException("Invalid workspace.");
            var parent = new DirectoryInfo(path);
            while (!parent.Exists && parent.Parent is not null)
                parent = parent.Parent;
            using var probe = new FileStream(Path.Combine(parent.FullName, Path.GetRandomFileName()),
                FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
            probe.WriteByte(0);
            return new("Storage", Verdict.PASS, "The workspace or its nearest existing parent is writable.");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return new("Storage", error is UnauthorizedAccessException ? Verdict.ACCESS_DENIED : Verdict.PREREQUISITE_MISSING,
                "The local workspace is unavailable. Use --data-dir with a writable local folder.");
        }
    }
}

internal static class AssessmentReports
{
    private static readonly JsonSerializerOptions Json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    internal static string Write(string root, List<Finding> findings)
    {
        string path = Path.Combine(root, "local-evidence", "assessment-" +
            DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmssfff") + "-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(path);
        string local = Path.Combine(path, "assessment.json");
        string html = string.Concat(findings.Select(item =>
            $"<tr><td>{Html(item.Test)}</td><td>{Html(item.Algorithm ?? "")}</td><td>{Html(item.Origin ?? "")}</td>" +
            $"<td>{Html(item.Status.ToString())}</td><td>{Html(item.Detail)}</td></tr>"));
        File.WriteAllText(Path.Combine(path, "assessment.html"),
            "<!doctype html><meta charset=\"utf-8\"><title>QUANTICO assessment</title><h1>QUANTICO assessment</h1>" +
            "<p>Local evidence. Use the export command for a shareable report.</p>" +
            "<table><tr><th>Test</th><th>Algorithm</th><th>Origin</th><th>Status</th><th>Evidence</th></tr>" + html + "</table>");
        string csv = "Origin,Algorithm,Group,CipherSuite,Status,NativeError,EventIds\n" +
            string.Join('\n', findings.Where(item => item.Test == "TlsHandshake").Select(item =>
                $"{item.Origin},{item.Algorithm},{item.Group},{item.CipherSuite},{item.Status},{item.NativeError},\"{item.EventIds}\"")) + "\n";
        File.WriteAllText(Path.Combine(path, "matrix.csv"), csv);

        File.WriteAllText(local, JsonSerializer.Serialize(findings, Json));

        string publicDirectory = Path.Combine(root, "public-reports");
        Directory.CreateDirectory(publicDirectory);
        string reportPath = Path.Combine(publicDirectory, Path.GetFileName(path) + "-public-report.html");
        if (PrivacyReport.Run(local, reportPath) != 0)
            Console.Error.WriteLine("Local evidence was saved. The automatic shareable copy was blocked.");
        else
            Console.WriteLine($"Sanitized local copy: {reportPath}");
        return path;
    }

    internal static int Display(string root)
    {
        string? file = Latest(root);
        if (file is null)
        {
            Console.Error.WriteLine("No assessment found. Run quantico assess first.");
            return 3;
        }
        var findings = JsonSerializer.Deserialize<List<Finding>>(File.ReadAllText(file), Json) ?? throw new JsonException();
        Summarize(findings);
        Console.WriteLine($"Report directory: {Path.GetDirectoryName(file)}");
        return 0;
    }

    internal static int Export(string root, string? output)
    {
        string? file = Latest(root);
        if (file is null)
        {
            Console.Error.WriteLine("No assessment found. Run quantico assess first.");
            return 3;
        }
        if (output is null)
        {
            string folder = Path.Combine(root, "public-reports");
            Directory.CreateDirectory(folder);
            output = Path.Combine(folder, $"assessment-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmssfff}-public-report.json");
        }
        return PrivacyReport.Run(file, output);
    }

    private static string? Latest(string root)
    {
        var path = Path.Combine(root, "local-evidence");
        return Directory.Exists(path) ? Directory.EnumerateDirectories(path, "assessment-*")
            .OrderDescending(StringComparer.Ordinal)
            .Select(directory => Path.Combine(directory, "assessment.json")).FirstOrDefault(File.Exists) : null;
    }

    internal static void Summarize(List<Finding> results)
    {
        Console.WriteLine("Assessment summary");
        Console.WriteLine("  " + string.Join(" | ", results.GroupBy(item => item.Status).OrderBy(group => group.Key)
            .Select(group => $"{group.Key} {group.Count()}")));
        var tests = results.Where(item => item.Test == "TlsHandshake").ToArray();
        foreach (var profile in tests.GroupBy(item => (item.Algorithm, item.Origin)))
            Console.WriteLine($"  {profile.Key.Algorithm} ({profile.Key.Origin}): {profile.Count(i => i.Status == Verdict.PASS)}/{profile.Count()} TLS cases passed.");
        var rsa = tests.Where(item => item.Algorithm == "RSA" && item.Origin == "Windows").ToArray();
        if (rsa.Any(item => item.Status == Verdict.PASS && item.Group == "X25519MLKEM768"))
            Console.WriteLine("  Hybrid TLS established with the RSA control.");
        if (rsa.Any(item => item.Status == Verdict.PASS) &&
            tests.Any(item => item.Algorithm == "ML-DSA-65" && item.Status == Verdict.INCOMPATIBLE))
            Console.WriteLine("  ML-DSA-65 authentication was rejected during TLS negotiation despite a working RSA control. Review the matching credential and ClientHello evidence.");
        if (results.Any(item => item.Status == Verdict.PREREQUISITE_MISSING))
            Console.WriteLine("  See unmet prerequisites in the local report before rerunning affected tests.");
    }

    private static string Html(string value) => HtmlEncoder.Default.Encode(value);
}
