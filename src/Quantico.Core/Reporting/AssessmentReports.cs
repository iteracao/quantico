using System.Text.Json;
using System.Text.Json.Serialization;

namespace Quantico;

public sealed class AssessmentReports(ApplicationIdentity identity)
{
    private static readonly JsonSerializerOptions Json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    internal (AssessmentHistoryEntry Entry, ExportResult PublicExport) Write(string root, List<Finding> findings,
        DateTimeOffset started, long durationMs, AssessmentMode mode, bool openSslEnabled, bool interrupted)
    {
        string id = "assessment-" + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmssfff") + "-" +
            Guid.NewGuid().ToString("N")[..8];
        string path = Path.Combine(root, "local-evidence", id);
        Directory.CreateDirectory(path);
        string local = Path.Combine(path, "assessment.json");
        var metadata = new Finding("AssessmentMetadata", Verdict.PASS, "Run timing covers prerequisite and assessment probes.",
            AssessmentId: id, ApplicationVersion: identity.Version, ApplicationBuild: identity.ShortRevision, StartedUtc: started.ToString("O"),
            CompletedUtc: DateTimeOffset.UtcNow.ToString("O"), DurationMs: durationMs.ToString(System.Globalization.CultureInfo.InvariantCulture),
            RunMode: mode.ToString(), ExecutionMode: openSslEnabled ? "Windows + OpenSSL" : "Native only",
            RunCompletion: interrupted ? "Interrupted" : "Finished");
        Finding[] records = [metadata, .. findings];
        var json = JsonSerializer.Serialize(records, Json);
        var rows = JsonSerializer.Deserialize<Dictionary<string, string>[]>(json, Json)!;
        File.WriteAllText(Path.Combine(path, "assessment.html"), AssessmentDashboard.Render(rows, sanitized: false));
        var tls = rows.Where(row => row.GetValueOrDefault("Test") is "TlsHandshake" or "TlsProtocol").ToArray();
        if (tls.Length > 0)
            File.WriteAllText(Path.Combine(path, "matrix.csv"), RenderCsv(tls));
        File.WriteAllText(local, json);

        ExportResult export;
        try
        {
            string publicDirectory = Path.Combine(root, "public-reports");
            Directory.CreateDirectory(publicDirectory);
            string reportPath = Path.Combine(publicDirectory, id + "-public-report.html");
            export = ExportEvidence(local, reportPath);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // The local assessment is already complete and remains available.
            export = new(ExportStatus.Blocked);
        }
        return (Describe(root, path), export);
    }

    private static string RenderCsv(Dictionary<string, string>[] rows)
    {
        static string Quote(string value) => "\"" + value.Replace("\"", "\"\"") + "\"";
        var fields = rows.SelectMany(row => row.Keys).Distinct(StringComparer.Ordinal).ToArray();
        return string.Join(',', fields.Select(Quote)) + "\n" +
            string.Join('\n', rows.Select(row => string.Join(',', fields.Select(field => Quote(row.GetValueOrDefault(field, "")))))) + "\n";
    }


    /// <summary>Finds existing assessments newest first without modifying the workspace.</summary>
    public IReadOnlyList<AssessmentHistoryEntry> History(string root)
    {
        var path = Path.Combine(root, "local-evidence");
        return Directory.Exists(path) ? Directory.EnumerateDirectories(path, "assessment-*")
            .OrderDescending(StringComparer.Ordinal)
            .Where(directory => File.Exists(Path.Combine(directory, "assessment.json")))
            .Select(directory => Describe(root, directory)).ToArray() : [];
    }

    /// <summary>Reads structured local findings from a discovered assessment.</summary>
    public SavedAssessment Read(AssessmentHistoryEntry entry)
    {
        var findings = JsonSerializer.Deserialize<Finding[]>(File.ReadAllText(entry.EvidencePath), Json)
            ?? throw new JsonException();
        return new(entry, findings);
    }

    /// <summary>Exports the latest assessment with the existing fail-closed privacy projection.</summary>
    public ExportResult ExportLatest(string root, string? output = null)
    {
        var entry = History(root).FirstOrDefault();
        if (entry is null)
            return new(ExportStatus.NoAssessment);
        if (output is null)
        {
            string folder = Path.Combine(root, "public-reports");
            Directory.CreateDirectory(folder);
            output = Path.Combine(folder, $"assessment-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmssfff}-public-report.json");
        }
        return ExportEvidence(entry.EvidencePath, output);
    }

    /// <summary>Validates and sanitizes an evidence file into a fresh local destination.</summary>
    public ExportResult ExportEvidence(string input, string output) => PrivacyReport.Export(input, output);

    private static AssessmentHistoryEntry Describe(string root, string directory)
    {
        string id = Path.GetFileName(directory);
        static string? Existing(string file) => File.Exists(file) ? file : null;
        return new(id, directory, Path.Combine(directory, "assessment.json"),
            Existing(Path.Combine(directory, "assessment.html")),
            Existing(Path.Combine(directory, "matrix.csv")),
            Existing(Path.Combine(root, "public-reports", id + "-public-report.html")));
    }
}
