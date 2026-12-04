
using Quantico;

namespace Quantico.Desktop;

public sealed record OpenSslNotice(string Text, bool Warning = false, bool Bad = false)
{
    internal static OpenSslNotice From(Finding? discovery, bool fullRunSaved = false) => discovery?.Status switch
    {
        Verdict.SKIPPED when fullRunSaved => new(
            "OpenSSL-dependent tests were skipped because this full assessment ran in native-only mode. Turn off Native only and run Full again to include them.", Warning: true),
        Verdict.SKIPPED => new("Native only is selected. Full assessments will skip OpenSSL-dependent tests.", Warning: true),
        Verdict.PREREQUISITE_MISSING => new(
            "OpenSSL was enabled but no installation was detected. OpenSSL-dependent tests cannot run. Select a trusted OpenSSL 3.5+ executable in Settings.", Bad: true),
        Verdict.INCOMPATIBLE => new(
            "The detected OpenSSL installation is incompatible. Select a trusted OpenSSL 3.5+ executable in Settings.", Bad: true),
        _ => new(discovery?.Detail ?? "OpenSSL status was not recorded.")
    };
}

public sealed record ReadinessCard(string Label, string Value, bool Good = false, bool Bad = false);
public sealed record ControlSummary(string Label, string Count, string Note, double Ratio, bool Good, bool Bad);
public sealed record HistoryRow(AssessmentHistoryEntry Entry, string Date, string Version, string Mode,
    string Duration, IReadOnlyList<VerdictLabel> Summary, IReadOnlyList<Finding> Findings)
{
    internal static HistoryRow From(SavedAssessment saved)
    {
        var meta = saved.Findings.FirstOrDefault(x => x.Test == "AssessmentMetadata");
        string mode = ModeOf(saved.Findings);
        string date = DateTimeOffset.TryParse(meta?.StartedUtc, out var start) ? start.ToLocalTime().ToString("g") : saved.Entry.Id;
        string elapsed = double.TryParse(meta?.DurationMs, System.Globalization.CultureInfo.InvariantCulture, out var ms)
            ? $"{ms / 1000:0.0} s" : "Unrecorded";
        return new(saved.Entry, date, meta?.ApplicationVersion ?? "Unrecorded", mode, elapsed,
            EvidencePresentation.Counts(saved.Findings), saved.Findings);
    }
    public string Context => Describe(Findings, Entry.Id);
    internal static string Describe(IReadOnlyList<Finding> findings, string? fallbackId = null)
    {
        if (findings.Count == 0)
            return "Assessment context unavailable.";
        var meta = findings.FirstOrDefault(x => x.Test == "AssessmentMetadata");
        var windows = findings.FirstOrDefault(x => x.Test == "System");
        var peer = findings.FirstOrDefault(x => x.Test == "OpenSSL");
        string mode = ModeOf(findings);
        string execution = ExecutionOf(findings);
        string when = DateTimeOffset.TryParse(meta?.StartedUtc, out var start) ? start.ToLocalTime().ToString("g") : "Date unrecorded";
        string build = meta?.ApplicationBuild ?? "unrecorded";
        string duration = double.TryParse(meta?.DurationMs, System.Globalization.CultureInfo.InvariantCulture, out var ms)
            ? $"{ms / 1000:0.0} s" : "Duration unrecorded";
        int observed = findings.Count(x => x.Test != "AssessmentMetadata");
        return $"{when} | {meta?.AssessmentId ?? fallbackId ?? "Identifier unrecorded"}\n" +
            $"{mode} | {execution} | {PeerSummary(peer)}\n" +
            $"{windows?.Detail ?? "Windows environment unrecorded"} | QUANTICO {meta?.ApplicationVersion ?? "unrecorded"} (build {build})\n" +
            $"{duration} | Execution: {meta?.RunCompletion ?? (findings.Any(x => x.Test == "AssessmentMode" && x.Status == Verdict.INCONCLUSIVE) ? "Interrupted" : "Completion unrecorded")} | {observed} recorded observations";
    }

    internal static string ModeOf(IReadOnlyList<Finding> findings) =>
        findings.FirstOrDefault(x => x.Test == "AssessmentMetadata")?.RunMode ??
        (findings.Any(x => x.Test == "AssessmentMode" && x.Status == Verdict.SKIPPED) ? "Quick" :
            findings.Any(AssessmentPresentation.IsTls) ? "Full" : "Type unrecorded");

    internal static string ExecutionOf(IReadOnlyList<Finding> findings) =>
        findings.FirstOrDefault(x => x.Test == "AssessmentMetadata")?.ExecutionMode ??
        (findings.FirstOrDefault(x => x.Test == "OpenSSL")?.Status == Verdict.PASS ? "Windows + OpenSSL" :
            findings.Any(x => x.Test == "OpenSSL" && x.Status == Verdict.SKIPPED) ? "Native only" : "Execution mode unrecorded");

    private static string PeerSummary(Finding? peer) => peer switch
    {
        { Status: Verdict.SKIPPED } => "OpenSSL skipped",
        { ComponentVersion: { } version } => $"OpenSSL {version}",
        { Status: Verdict.PREREQUISITE_MISSING } => "OpenSSL unavailable",
        _ => "OpenSSL version unrecorded"
    };

    public string Label => $"{Date}  ·  {Mode}  ·  {Version}";
}

public sealed record EvidenceRow(string Name, string Context, string Status, string Detail, string Search, Verdict Verdict, bool Recovered)
{
    internal static EvidenceRow From(Finding finding)
    {
        var fields = Fields.Select(p => (p.Name, Value: p.GetValue(finding)?.ToString()))
            .Where(p => !string.IsNullOrEmpty(p.Value));
        string details = string.Join(Environment.NewLine, fields.Select(field =>
            $"{field.Name}: {AssessmentPresentation.Decode(field.Name, field.Value!, "")}"));
        string Join(params string?[] values) => string.Join(" | ", values.Where(value => !string.IsNullOrWhiteSpace(value)));
        string title = Join(finding.Algorithm, finding.Variant, finding.Test, finding.Component, finding.StoreScope);
        string context = AssessmentPresentation.IsTls(finding)
            ? Join(finding.Origin, finding.Provider, $"{finding.TlsClient ?? "?"} -> {finding.TlsServer ?? "?"}", finding.Protocol,
                $"Requested: {Join(finding.Group, finding.RequestedSignature, finding.CipherSuite)}",
                $"Observed: {Join(finding.NegotiatedGroup, finding.NegotiatedSignature, finding.NegotiatedCipherSuite)}")
            : Join(finding.ComponentVersion, finding.Readiness?.ToString(), finding.Provider, finding.Origin,
                finding.Test is "CertificateStore" or "System" ? finding.Detail : null);
        bool recovered = finding.Recovery == "Recovered";
        return new(title, context, recovered ? $"{finding.Status} | recovered" : finding.Status.ToString(),
            details, Join(title, context, details), finding.Status, recovered);
    }
    private static readonly System.Reflection.PropertyInfo[] Fields = typeof(Finding).GetProperties()
        .Where(p => p.Name != nameof(Finding.Readiness)).ToArray();
    public bool Good => AssessmentPresentation.StatusTone(Verdict) == "pass";
    public bool Bad => AssessmentPresentation.StatusTone(Verdict) == "error";
    public bool Warning => AssessmentPresentation.StatusTone(Verdict) == "warning";

}

public sealed record VerdictLabel(string Text, Verdict? Status)
{
    public bool Good => AssessmentPresentation.StatusTone(Status) == "pass";
    public bool Bad => AssessmentPresentation.StatusTone(Status) == "error";
    public bool Neutral => Status is null;
    public bool Warning => AssessmentPresentation.StatusTone(Status) == "warning";
}

public sealed class ReadinessCell(IReadOnlyList<Verdict> verdicts)
{
    public IReadOnlyList<VerdictLabel> Labels { get; } = verdicts.Count == 0
        ? [new("—", null)]
        : verdicts.Select(verdict => new VerdictLabel(verdict.ToString(), verdict)).ToArray();
    public string Text { get; } = verdicts.Count == 0 ? "—" : string.Join(" / ", verdicts);
    public bool Good { get; } = verdicts is [Verdict.PASS];
    public bool Bad { get; } = verdicts.Any(v => v is Verdict.FAIL or Verdict.ACCESS_DENIED or Verdict.INCOMPATIBLE);
    public bool Warning => !Good && !Bad && !Neutral;
    public bool Neutral { get; } = verdicts.Count == 0 || verdicts is [Verdict.SKIPPED];
}

public sealed record ReadinessRow(string Name, string Scope, ReadinessCell Available, ReadinessCell Registered, ReadinessCell Enabled,
    ReadinessCell Operational, ReadinessCell Interoperable, string Detail)
{
    internal static IEnumerable<ReadinessRow> From(IEnumerable<Finding> findings) =>
        findings.Where(f => f.Algorithm is not null && f.Readiness is not null)
            .GroupBy(f => (f.Algorithm, f.Variant, f.Origin, f.Provider, f.TlsClient, f.TlsServer), f => f)
            .OrderBy(g => AssessmentPresentation.Family(g.Key.Algorithm!), StringComparer.Ordinal)
            .Select(g =>
            {
                ReadinessCell Value(ReadinessLevel level) => new(g.Where(f => f.Readiness == level)
                    .Select(f => f.Status).Distinct().ToArray());
                return new ReadinessRow(string.Join(" · ", new[] { g.Key.Algorithm, g.Key.Variant }.OfType<string>()),
                    string.Join(" · ", new[] { g.Key.Origin, g.Key.Provider, g.Key.TlsClient, g.Key.TlsServer }.OfType<string>()),
                    Value(ReadinessLevel.Available), Value(ReadinessLevel.Registered), Value(ReadinessLevel.Enabled),
                    Value(ReadinessLevel.Operational), Value(ReadinessLevel.Interoperable),
                    string.Join(Environment.NewLine + Environment.NewLine, g.Select(f => EvidenceRow.From(f).Detail)));
            });
}

internal static class EvidencePresentation
{
    internal static IReadOnlyList<VerdictLabel> Counts(IEnumerable<Finding> rows) =>
        rows.Where(f => f.Test != "AssessmentMetadata").GroupBy(f => f.Status)
            .OrderBy(g => g.Key).Select(g => new VerdictLabel($"{g.Count()} {g.Key}", g.Key)).ToArray();

    internal static bool IsTls(Finding f) => AssessmentPresentation.IsTls(f);

    internal static IReadOnlyList<ReadinessCard> Cards(IReadOnlyList<Finding> findings)
    {
        ReadinessCard Find(string label, Func<Finding, bool> predicate)
        {
            var match = findings.Where(predicate).ToArray();
            var pass = match.Where(f => f.Status == Verdict.PASS && f.Readiness is not null)
                .OrderByDescending(f => f.Readiness).FirstOrDefault();
            if (pass is not null)
            {
                bool mixed = match.Any(f => f.Readiness == pass.Readiness && f.Status != Verdict.PASS);
                return new(label, $"{pass.Readiness} in tested scope" + (mixed ? " (mixed)" : ""), Good: !mixed);
            }
            if (match.Length > 0 && match.All(f => f.Status == Verdict.SKIPPED))
                return new(label, "Skipped");
            return match.Any(f => f.Status == Verdict.INCOMPATIBLE) ? new(label, "Incompatible", Bad: true)
                : new(label, match.Length == 0 ? "Awaiting evidence" : "No verified result");
        }
        return [
            Find("ML-KEM", f => f.Algorithm?.StartsWith("ML-KEM", StringComparison.Ordinal) == true),
            Find("ML-DSA", f => !IsTls(f) && f.Algorithm?.StartsWith("ML-DSA", StringComparison.Ordinal) == true),
            Find("Hybrid TLS", f => IsTls(f) && f.Group == "X25519MLKEM768"),
            Find("ML-DSA TLS · Schannel", f => IsTls(f) && f.TlsServer == "Schannel" && f.Algorithm?.StartsWith("ML-DSA", StringComparison.Ordinal) == true)
        ];
    }

    internal static IReadOnlyList<ControlSummary> Controls(IReadOnlyList<Finding> findings)
    {
        var tls = findings.Where(f => f.Test == "TlsHandshake").ToArray();
        (string Label, Func<Finding, bool> Select)[] profiles =
        [
            ("Schannel · ECDSA classical", f => f.TlsServer == "Schannel" && f.Algorithm == "ECDSA" && f.Group != "X25519MLKEM768"),
            ("Schannel · ECDSA hybrid", f => f.TlsServer == "Schannel" && f.Algorithm == "ECDSA" && f.Group == "X25519MLKEM768"),
            ("Schannel | RSA classical", f => f.TlsServer == "Schannel" && f.Algorithm == "RSA" && f.Group != "X25519MLKEM768"),
            ("Schannel | RSA hybrid", f => f.TlsServer == "Schannel" && f.Algorithm == "RSA" && f.Group == "X25519MLKEM768")
        ];
        var certificateProfiles = tls.Where(f => f.Algorithm?.StartsWith("ML-DSA-", StringComparison.Ordinal) == true)
            .Select(f => (f.TlsServer, f.Algorithm)).Distinct().OrderBy(x => x.TlsServer).ThenBy(x => x.Algorithm);
        var summaries = new List<ControlSummary>();
        foreach (var (label, select) in profiles.Concat(certificateProfiles.Select(profile =>
            ($"{profile.TlsServer} | {profile.Algorithm} certificate", (Func<Finding, bool>)(f =>
                f.TlsServer == profile.TlsServer && f.Algorithm == profile.Algorithm)))))
        {
            var rows = tls.Where(select).ToArray();
            if (rows.Length == 0)
                continue;
            int passed = rows.Count(f => f.Status == Verdict.PASS);
            bool incompatible = rows.Any(f => f.Status == Verdict.INCOMPATIBLE);
            summaries.Add(new(label, $"{passed}/{rows.Length}",
                string.Join(" | ", rows.GroupBy(row => row.Status).OrderBy(group => group.Key).Select(group => $"{group.Count()} {group.Key}")),
                100.0 * passed / rows.Length, passed == rows.Length, incompatible));
        }
        return summaries;
    }

    internal static string Compare(HistoryRow earlier, HistoryRow later)
    {
        if (earlier.Entry.Id == later.Entry.Id)
            return "Choose two different assessments.";
        var old = earlier.Findings.Where(f => f.Test != "AssessmentMetadata").ToLookup(Key);
        var current = later.Findings.Where(f => f.Test != "AssessmentMetadata").ToLookup(Key);
        var lines = new List<string> { $"{earlier.Label} → {later.Label}",
            "Coverage and environment differences are shown separately from observed verdict changes." };
        if (HistoryRow.ExecutionOf(earlier.Findings) != HistoryRow.ExecutionOf(later.Findings) ||
            HistoryRow.ModeOf(earlier.Findings) != HistoryRow.ModeOf(later.Findings))
            lines.Add("Configuration differs. Compare only profiles exercised in both assessments.");
        if (!earlier.Findings.Where(f => f.Test is "System" or "OpenSSL").Select(f => (f.Test, f.OsBuild, f.Architecture, f.ComponentVersion, f.Status))
            .SequenceEqual(later.Findings.Where(f => f.Test is "System" or "OpenSSL").Select(f => (f.Test, f.OsBuild, f.Architecture, f.ComponentVersion, f.Status))))
            lines.Add("Environment or peer dependency differs. Attribution requires matching conditions.");
        int headerLines = lines.Count;
        foreach (var key in old.Select(g => g.Key).Union(current.Select(g => g.Key), StringComparer.Ordinal).Order())
        {
            var before = old[key].ToArray();
            var after = current[key].ToArray();
            if (before.Length != after.Length || before.All(f => f.Status == Verdict.SKIPPED) != after.All(f => f.Status == Verdict.SKIPPED))
                lines.Add($"Coverage · {key} · {before.Length} → {after.Length}");
            else if (!before.Select(f => f.Status).Order().SequenceEqual(after.Select(f => f.Status).Order()))
            {
                bool newlyVerified = after.Any(f => f.Status == Verdict.PASS) && before.All(f => f.Status != Verdict.PASS);
                bool lostPass = before.Any(f => f.Status == Verdict.PASS) && after.All(f => f.Status != Verdict.PASS);
                if (newlyVerified)
                    lines.Add($"Newly verified {after[0].Level ?? "observation"} | {key}");
                if (lostPass)
                    lines.Add($"Previously verified observation changed | {key}");
                lines.Add($"Observed verdicts · {key} · {string.Join(", ", before.Select(f => f.Status))} → {string.Join(", ", after.Select(f => f.Status))}");
            }
            if (key.Split(" | ")[0] is "System" or "Runtime" or "Component" or "OpenSSL" or "Provider" or "WindowsConfiguration"
                && !before.Select(f => f.Detail).SequenceEqual(after.Select(f => f.Detail)))
                lines.Add($"Environment · {key} · evidence differs");
        }
        return lines.Count == headerLines ? string.Join(Environment.NewLine, lines.Append("No differences in the compared fields.")) : string.Join(Environment.NewLine, lines);
    }

    private static string Key(Finding f) => string.Join(" | ", new[]
    {
        f.Test, f.Algorithm, f.Variant, f.Component, f.Origin, f.Provider, f.TlsClient, f.TlsServer, f.Protocol, f.Group, f.CipherSuite,
        f.RequestedSignature, f.TrustContext, f.Level
    }.TakeWhileWithTrailingValues());
}

internal static class EvidenceKeyFormatting
{
    internal static IEnumerable<string?> TakeWhileWithTrailingValues(this string?[] values) =>
        values.Take(Array.FindLastIndex(values, value => value is not null) + 1);
}
