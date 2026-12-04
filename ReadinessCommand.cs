using Quantico;
using System.Diagnostics;
using System.Text.Json;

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
        Console.WriteLine(Identity.BuildLabel);
        Console.WriteLine("""
            QUANTICO | Post-Quantum Readiness Assessment
              quantico doctor [--openssl FILE]       Check prerequisites without creating keys
              quantico setup [--yes]                 Prepare a local workspace with consent
              quantico assess [--quick | --full]     Run assessment (default: full)
              quantico report                        Display the latest assessment
              quantico export [--output FILE]        Create a sanitized local report
              quantico cleanup                       Recover tracked laboratory keys
              quantico --help | --version            Show usage or build information
            Use --data-dir DIRECTORY to select a separate local workspace.
            Optional: assess --full --machine-keys --yes uses elevated temporary machine keys.
            Existing --list, --thumbprint and --native probes remain available.
            """);
    }

    internal static Task<int> Menu()
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected)
        {
            Help();
            return Task.FromResult(0);
        }

        return MenuLoop(Console.In, Run, sanitized =>
        {
            var options = ReadinessOptions.Parse(["report"]);
            OpenLatest(options.DataDirectory, sanitized);
        });
    }

    internal static async Task<int> MenuLoop(TextReader input, Func<string[], Task<int>> execute, Action<bool> open)
    {
        while (true)
        {
            Console.WriteLine();
            Console.WriteLine(Identity.BuildLabel);
            Console.WriteLine("""
                  1  Check prerequisites
                  2  Run a quick assessment
                  3  Run a full assessment
                  4  Show the latest assessment summary
                  5  Set up a local workspace
                  6  Export a sanitized report
                  7  Recover abandoned laboratory keys
                  8  Open the latest local HTML report
                  9  Open the latest sanitized HTML report
                  0  Exit
                """);
            Console.Write("Select an option: ");
            string? choice = input.ReadLine()?.Trim();
            if (choice is "0" or null)
                return 0;
            if (choice is "8" or "9")
            {
                open(choice == "9");
                continue;
            }

            string[]? command = choice switch
            {
                "1" => ["doctor"], "2" => ["assess", "--quick"], "3" => ["assess", "--full"], "4" => ["report"],
                "5" => ["setup"], "6" => ["export"], "7" => ["cleanup"], _ => null
            };
            if (command is null)
                Console.WriteLine("Choose one of the listed numbers.");
            else
                await execute(command);
        }
    }

    internal static async Task<int> Run(string[] args)
    {
        try
        {
            if (!Matches(args[0]))
                throw new ArgumentException("Unknown menu option.");
            var options = ReadinessOptions.Parse(args);
            if (options.Command is "report" or "export")
                return options.Command == "report" ? Display(options.DataDirectory) :
                    RenderExport(Application.Reports.ExportLatest(options.DataDirectory, options.Output));

            if (!OperatingSystem.IsWindows())
            {
                Console.Error.WriteLine("Windows is required for the native assessment. The report and export commands can run independently.");
                return 3;
            }

            using var cancel = new CancellationTokenSource();
            ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; cancel.Cancel(); };
            Console.CancelKeyPress += handler;
            try { return await Execute(options, cancel.Token); }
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


    internal static readonly ApplicationIdentity Identity = ApplicationIdentity.FromAssembly(typeof(ReadinessCommand).Assembly);
    private static readonly AssessmentApplication Application = new(Identity, WorkerHost());

    private static OpenSslWorkerHost WorkerHost()
    {
        string host = Environment.ProcessPath!;
        return new(host, Path.GetFileNameWithoutExtension(host).Equals("dotnet", StringComparison.OrdinalIgnoreCase)
            ? typeof(ReadinessCommand).Assembly.Location : null);
    }

    private sealed class InlineProgress(Action<AssessmentProgress> report) : IProgress<AssessmentProgress>
    {
        public void Report(AssessmentProgress value) => report(value);
    }

    private static void RenderProgress(AssessmentProgress value, bool quick)
    {
        var finding = value.Finding;
        switch (value.Kind)
        {
            case AssessmentProgressKind.StageStarted:
                Console.WriteLine(value.Stage switch
                {
                    AssessmentStage.Discovery => "Stage 1/3 | Checking system and dependencies",
                    AssessmentStage.Probes when quick => "Stage 2/3 | Read-only capability assessment",
                    AssessmentStage.Probes => "Stage 2/3 | Laboratory cryptographic and TLS tests",
                    _ => "Stage 3/3 | Writing local and sanitized reports"
                });
                break;
            case AssessmentProgressKind.Finding when finding?.Test is "System" or "Runtime" or "OpenSSL" or
                "Loopback" or "Identity" or "Storage" or "CertificateStore" or "Provider":
                Console.WriteLine($"  [{finding.Status}] {finding.Test}: {finding.Detail}");
                break;
            case AssessmentProgressKind.CertificateProfile:
                Console.WriteLine($"Certificate profile {value.Index}/{value.Total} | {value.Origin} {value.Algorithm}");
                break;
            case AssessmentProgressKind.OpenSslControl:
                Console.WriteLine($"Testing independent OpenSSL {value.Algorithm} controls...");
                break;
            case AssessmentProgressKind.TlsCase when finding is not null:
                var status = finding.Test == "Cleanup" ? "worker cleanup unverified" : finding.Status.ToString();
                Console.WriteLine($"  {finding.Group,-16} {finding.CipherSuite,-24} {status}");
                break;
        }
    }

    private static async Task<int> Execute(ReadinessOptions options, CancellationToken token)
    {
        var workspace = new AssessmentWorkspace(options.DataDirectory, options.OpenSsl);
        if (options.Command == "cleanup")
        {
            var result = Application.Recover(workspace);
            Console.WriteLine($"Laboratory leases removed: {result.Removed}. Retained: {result.Retained}. Assessment evidence is untouched.");
            return (int)result.Status;
        }

        Console.WriteLine(Identity.BuildLabel);
        var progress = new InlineProgress(value => RenderProgress(value, options.Quick));
        if (options.Command == "doctor")
        {
            var result = await Application.DiagnoseAsync(workspace, progress, token);
            return (int)result.Status;
        }

        if (options.Command == "setup")
        {
            var result = await Application.InitializeWorkspaceAsync(workspace, options.Yes, ConfirmWorkspace, progress, token);
            if (result.Status == AssessmentStatus.Success)
                Console.WriteLine("Local workspace ready. OpenSSL installation, if needed, is a separate user action.");
            return (int)result.Status;
        }

        var assessment = await Application.AssessAsync(new(workspace, options.Quick ? AssessmentMode.Quick : AssessmentMode.Full,
            options.Machine ? LaboratoryKeyScope.Machine : LaboratoryKeyScope.CurrentUser, options.Yes), progress, token);
        if (assessment.SanitizedExport is { } export)
        {
            if (export.Status == ExportStatus.Success)
            {
                RenderExport(export);
                Console.WriteLine($"Sanitized local copy: {export.Destination}");
            }
            else
                Console.Error.WriteLine("Local evidence was saved. The automatic shareable copy failed. Retry with export and a writable destination.");
        }
        Summarize(assessment.Findings);
        if (assessment.Report is { } entry)
            Console.WriteLine($"Report directory: {entry.Directory}");
        else
            Console.Error.WriteLine("Reports require a writable local workspace. Use --data-dir.");
        return (int)assessment.Status;
    }

    private static ValueTask<bool> ConfirmWorkspace(AuthorizationRequest request, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (Console.IsInputRedirected)
        {
            Console.Error.WriteLine("Use setup --yes to authorize workspace creation in unattended mode.");
            return ValueTask.FromResult(false);
        }
        Console.Write("Create a local QUANTICO workspace? [y/N] ");
        return ValueTask.FromResult(string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase));
    }

    private static void OpenLatest(string root, bool sanitized)
    {
        var entry = Application.Reports.History(root).FirstOrDefault();
        if (entry is null)
        {
            Console.Error.WriteLine("No assessment found. Run an assessment first.");
            return;
        }
        var path = sanitized ? entry.SanitizedHtmlPath : entry.LocalHtmlPath;
        if (path is null)
        {
            Console.Error.WriteLine("The selected HTML report is unavailable. Use export to regenerate a sanitized copy.");
            return;
        }
        try
        {
            using var viewer = Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        }
        catch (Exception error) when (error is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            Console.Error.WriteLine($"Open this report in a browser: {path}");
        }
    }

    private static int Display(string root)
    {
        var entry = Application.Reports.History(root).FirstOrDefault();
        if (entry is null)
        {
            Console.Error.WriteLine("No assessment found. Run quantico assess first.");
            return 3;
        }
        Summarize(Application.Reports.Read(entry).Findings);
        Console.WriteLine($"Report directory: {entry.Directory}");
        return 0;
    }

    internal static int ExportEvidence(string input, string output) =>
        RenderExport(Application.Reports.ExportEvidence(input, output));

    private static int RenderExport(ExportResult result)
    {
        switch (result.Status)
        {
            case ExportStatus.Success:
                Console.WriteLine($"Sanitized report created locally ({result.RecordCount} records).");
                return 0;
            case ExportStatus.NoAssessment:
                Console.Error.WriteLine("No assessment found. Run quantico assess first.");
                return 3;
            default:
                Console.Error.WriteLine("Public export blocked. Check the report schema, format, and output location.");
                return 1;
        }
    }

    internal static void Summarize(IReadOnlyList<Finding> results)
    {
        Console.WriteLine("Assessment summary");
        var observations = results.Where(item => item.Test != "AssessmentMetadata").ToArray();
        Console.WriteLine("  " + string.Join(" | ", observations.GroupBy(item => item.Status).OrderBy(group => group.Key)
            .Select(group => $"{group.Key} {group.Count()}")));
        int recovered = observations.Count(item => item.Recovery == "Recovered");
        if (recovered > 0)
            Console.WriteLine($"  Recovered fallback observations: {recovered}.");
        var tests = results.Where(item => item.Test == "TlsHandshake").ToArray();
        foreach (var profile in tests.GroupBy(item => (item.Algorithm, item.Origin, Server: item.TlsServer ?? "Schannel")))
            Console.WriteLine($"  {profile.Key.Algorithm} ({profile.Key.Origin} certificate / {profile.Key.Server}): {profile.Count(i => i.Status == Verdict.PASS)}/{profile.Count()} TLS cases passed.");
        var rsa = tests.Where(item => item.Algorithm == "RSA" && item.Origin == "Windows" && item.TlsServer is null or "Schannel").ToArray();
        if (rsa.Any(item => item.Status == Verdict.PASS && item.NegotiatedGroup == "0x11EC"))
            Console.WriteLine("  Hybrid TLS established with the RSA control.");
        if (rsa.Any(item => item.Status == Verdict.PASS) &&
            tests.Any(item => item.Algorithm == "ML-DSA-65" && item.TlsServer is null or "Schannel" && item.Status == Verdict.INCOMPATIBLE))
            Console.WriteLine("  ML-DSA-65 authentication was rejected during TLS negotiation despite a working RSA control. Review the matching credential and ClientHello evidence.");
        if (results.Any(item => item.Status == Verdict.PREREQUISITE_MISSING))
            Console.WriteLine("  See unmet prerequisites in the local report before rerunning affected tests.");
    }


}
