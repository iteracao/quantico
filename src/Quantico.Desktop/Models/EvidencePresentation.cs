
using Quantico;

namespace Quantico.Desktop;

public sealed record ReadinessCard(string Label, string Value, bool Good = false, bool Bad = false);
public sealed record ControlSummary(string Label, string Count, string Note, double Ratio, bool Good, bool Bad);
public sealed record HistoryRow(AssessmentHistoryEntry Entry, string Date, string Version, string Mode,
    string Duration, string Summary, IReadOnlyList<Finding> Findings)
{
    internal static HistoryRow From(SavedAssessment saved)
    {
        var meta = saved.Findings.FirstOrDefault(x => x.Test == "AssessmentMetadata");
        var modeFinding = saved.Findings.FirstOrDefault(x => x.Test == "AssessmentMode");
        string mode = modeFinding?.Status switch
        {
            Verdict.SKIPPED => "Quick",
            Verdict.INCONCLUSIVE => "Interrupted",
            _ when saved.Findings.Any(x => x.Test is "Signature" or "TlsHandshake") => "Full",
            _ => "Unrecorded"
        };
        string date = DateTimeOffset.TryParse(meta?.StartedUtc, out var start) ? start.ToLocalTime().ToString("g") : saved.Entry.Id;
        string elapsed = double.TryParse(meta?.DurationMs, System.Globalization.CultureInfo.InvariantCulture, out var ms)
            ? $"{ms / 1000:0.0} s" : "Unrecorded";
        return new(saved.Entry, date, meta?.ApplicationVersion ?? "Unrecorded", mode, elapsed,
            EvidencePresentation.Counts(saved.Findings), saved.Findings);
    }
    public string Label => $"{Date}  ·  {Mode}  ·  {Version}";
}

public sealed record EvidenceRow(string Name, string Context, string Status, string Detail, string Search)
{
    internal static EvidenceRow From(Finding finding)
    {
        var fields = typeof(Finding).GetProperties()
            .Where(p => p.Name != nameof(Finding.Readiness))
            .Select(p => (p.Name, Value: p.GetValue(finding)?.ToString()))
            .Where(p => !string.IsNullOrEmpty(p.Value));
        string details = string.Join(Environment.NewLine, fields.Select(field => $"{field.Name}: {field.Value}"));
        var title = string.Join(" · ", new[] { finding.Algorithm, finding.Variant, finding.Test }.OfType<string>());
        var context = string.Join(" · ", new[] { finding.Readiness?.ToString(), finding.Provider, finding.TlsServer, finding.Protocol, finding.Group }.OfType<string>());
        return new(title, context, finding.Recovery == "Recovered" ? $"{finding.Status} · recovered" : finding.Status.ToString(),
            details, details);
    }
    public bool Good => Status == nameof(Verdict.PASS);
    public bool Bad => Status is nameof(Verdict.FAIL) or nameof(Verdict.ACCESS_DENIED) or nameof(Verdict.INCOMPATIBLE);
}

public sealed record ReadinessRow(string Name, string Scope, string Available, string Registered, string Enabled,
    string Operational, string Interoperable, string Detail)
{
    internal static IEnumerable<ReadinessRow> From(IEnumerable<Finding> findings) =>
        findings.Where(f => f.Algorithm is not null && f.Readiness is not null)
            .GroupBy(f => (f.Algorithm, f.Variant, f.Origin, f.Provider, f.TlsServer), f => f)
            .Select(g =>
            {
                string Value(ReadinessLevel level) => string.Join(" / ", g.Where(f => f.Readiness == level)
                    .Select(f => f.Status.ToString()).Distinct().DefaultIfEmpty("—"));
                return new ReadinessRow(string.Join(" · ", new[] { g.Key.Algorithm, g.Key.Variant }.OfType<string>()),
                    string.Join(" · ", new[] { g.Key.Origin, g.Key.Provider, g.Key.TlsServer }.OfType<string>()),
                    Value(ReadinessLevel.Available), Value(ReadinessLevel.Registered), Value(ReadinessLevel.Enabled),
                    Value(ReadinessLevel.Operational), Value(ReadinessLevel.Interoperable),
                    string.Join(Environment.NewLine + Environment.NewLine, g.Select(f => EvidenceRow.From(f).Detail)));
            });
}

internal static class EvidencePresentation
{
    internal static string Counts(IEnumerable<Finding> rows) =>
        string.Join("  ·  ", rows.Where(f => f.Test != "AssessmentMetadata").GroupBy(f => f.Status)
            .OrderBy(g => g.Key).Select(g => $"{g.Count()} {g.Key}"));

    internal static bool IsTls(Finding f) => f.Test is "TlsHandshake" or "TlsProtocol";

    internal static IReadOnlyList<ReadinessCard> Cards(IReadOnlyList<Finding> findings)
    {
        ReadinessCard Find(string label, Func<Finding, bool> predicate)
        {
            var match = findings.Where(predicate).ToArray();
            var pass = match.Where(f => f.Status == Verdict.PASS && f.Readiness is not null)
                .OrderByDescending(f => f.Readiness).FirstOrDefault();
            if (pass is not null)
                return new(label, pass.Readiness!.Value.ToString(), true);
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
            ("Schannel · ML-DSA-65", f => f.TlsServer == "Schannel" && f.Algorithm == "ML-DSA-65"),
            ("OpenSSL · ML-DSA-65", f => f.TlsServer == "OpenSSL" && f.Algorithm == "ML-DSA-65")
        ];
        var summaries = new List<ControlSummary>();
        foreach (var (label, select) in profiles)
        {
            var rows = tls.Where(select).ToArray();
            if (rows.Length == 0)
                continue;
            int passed = rows.Count(f => f.Status == Verdict.PASS);
            bool incompatible = rows.Any(f => f.Status == Verdict.INCOMPATIBLE);
            summaries.Add(new(label, $"{passed}/{rows.Length}",
                passed == rows.Length ? "Verified" : incompatible ? "Includes incompatibility" : "See evidence",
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
        foreach (var key in old.Select(g => g.Key).Union(current.Select(g => g.Key), StringComparer.Ordinal).Order())
        {
            var before = old[key].ToArray();
            var after = current[key].ToArray();
            if (before.Length != after.Length)
                lines.Add($"Coverage · {key} · {before.Length} → {after.Length}");
            else if (!before.Select(f => f.Status).Order().SequenceEqual(after.Select(f => f.Status).Order()))
                lines.Add($"Observed verdicts · {key} · {string.Join(", ", before.Select(f => f.Status))} → {string.Join(", ", after.Select(f => f.Status))}");
            if (key.Split(" | ")[0] is "System" or "Runtime" or "Component" or "OpenSSL" or "Provider" or "WindowsConfiguration"
                && !before.Select(f => f.Detail).SequenceEqual(after.Select(f => f.Detail)))
                lines.Add($"Environment · {key} · evidence differs");
        }
        return lines.Count == 2 ? string.Join(Environment.NewLine, lines.Append("No differences in the compared fields.")) : string.Join(Environment.NewLine, lines);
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
