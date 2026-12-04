using Quantico;
using Quantico.Desktop;

static void Require(bool expected, string assertion)
{
    if (!expected)
        throw new InvalidOperationException(assertion);
}

var desktop = typeof(DesktopViewModel).Assembly.GetReferencedAssemblies();
Require(desktop.Any(reference => reference.Name == "Quantico.Core") &&
    desktop.All(reference => reference.Name != "QuantumDiagnostics"), "Desktop must reference Core independently of CLI.");

Finding[] findings =
[
    new("Capability", Verdict.PASS, "Synthetic available observation.", "RSA", "Available", "Windows"),
    new("Signature", Verdict.PASS, "Synthetic operational observation.", "RSA", "Operational", "Windows"),
    new("TlsHandshake", Verdict.INCONCLUSIVE, "Requested and captured cipher differ.", "RSA", "Interoperable", "Windows",
        Group: "X25519", CipherSuite: "TLS_AES_128_GCM_SHA256", TlsServer: "Schannel", CapturedCipherSuite: "0x1302"),
    new("TlsHandshake", Verdict.INCOMPATIBLE, "Synthetic algorithm rejection.", "ML-DSA-65", "Interoperable", "Windows",
        TlsServer: "Schannel")
];
var algorithms = new AlgorithmBrowser();
algorithms.Load(ReadinessRow.From(findings));
algorithms.Search = "RSA";
Require(algorithms.Rows.All(row => row.Name.Contains("RSA", StringComparison.Ordinal)) &&
    algorithms.Rows.Any(row => row.Operational is { Text: "PASS", Good: true } && row.Registered is { Text: "—", Neutral: true }), "Readiness evidence and missing levels must remain distinct.");
Require(new ReadinessCell([Verdict.PASS, Verdict.NOT_SUPPORTED]).Warning &&
    new ReadinessCell([Verdict.PASS, Verdict.INCOMPATIBLE]).Bad &&
    new ReadinessCell([Verdict.SKIPPED]).Labels.Single().Warning,
    "Mixed and skipped verdicts must have distinct presentation.");
Require(DesktopPreferences.Load(new DesktopOptions(TemporaryPreferences: true)).Theme == "Dark",
    "A fresh desktop profile must default to dark.");
Require(new ReadinessCell([Verdict.PASS, Verdict.NOT_SUPPORTED]).Labels is
    [{ Good: true }, { Warning: true }] &&
    EvidencePresentation.Counts(findings).Single(label => label.Status == Verdict.PASS).Good &&
    EvidenceRow.From(findings[0] with { Recovery = "Recovered" }).Good,
    "PASS must keep its success color in mixed cells, summaries, and recovered observations.");
Require(DesktopPreferences.Load(new DesktopOptions(TemporaryPreferences: true)).NativeOnly &&
    !DesktopPreferences.Load(new DesktopOptions(OpenSsl: "openssl.exe", TemporaryPreferences: true)).NativeOnly,
    "Fresh profiles must default to native only unless an OpenSSL executable was requested.");
Require(OpenSslNotice.From(new("OpenSSL", Verdict.SKIPPED, ""), fullRunSaved: true) is
        { Warning: true, Bad: false } skipped && skipped.Text.Contains("were skipped") &&
    OpenSslNotice.From(new("OpenSSL", Verdict.PREREQUISITE_MISSING, "")) is { Warning: false, Bad: true } &&
    OpenSslNotice.From(new("OpenSSL", Verdict.INCOMPATIBLE, "")).Bad,
    "Intentionally skipped and unavailable OpenSSL must have distinct notices.");
var browser = new EvidenceBrowser();
browser.Load(findings.Select(EvidenceRow.From));
browser.Search = "Schannel 0x1302";
Require(browser.Rows.Count == 1 && browser.Rows[0].Status == "INCONCLUSIVE", "TLS filtering lost the reported verdict.");
browser.Search = "";
browser.Sort = "Classification";
Require(browser.Rows.Select(x => x.Status).SequenceEqual(browser.Rows.Select(x => x.Status).OrderBy(x => x, StringComparer.CurrentCultureIgnoreCase)),
    "Classification sorting failed.");
var cards = EvidencePresentation.Cards(findings);
Require(cards.Single(x => x.Label == "Hybrid TLS").Value == "Awaiting evidence" &&
    cards.Single(x => x.Label == "ML-DSA TLS · Schannel").Bad, "Readiness cards must distinguish no evidence and incompatibility.");
var a = new AssessmentHistoryEntry("a", "fixture", "fixture.json", null, null, null);
var b = a with { Id = "b" };
var comparison = EvidencePresentation.Compare(HistoryRow.From(new(a, findings)), HistoryRow.From(new(b, findings[..2])));
Require(comparison.Contains("Coverage") && !comparison.Contains("Observed verdicts ·"), "Coverage changes are not observed verdict changes.");
Finding[] quickHistory =
[
    new("AssessmentMetadata", Verdict.PASS, "", RunMode: "Quick", ExecutionMode: "Native only",
        RunCompletion: "Finished", ApplicationBuild: "75b7d5c"),
    new("OpenSSL", Verdict.SKIPPED, "")
];
Finding[] fullHistory =
[
    new("AssessmentMetadata", Verdict.PASS, "", RunMode: "Full", ExecutionMode: "Windows + OpenSSL"),
    new("OpenSSL", Verdict.PASS, "", ComponentVersion: "3.5.3"),
    findings[2]
];
Require(HistoryRow.Describe(quickHistory, "fixture").Contains("Native only") &&
    HistoryRow.Describe(fullHistory).Contains("OpenSSL 3.5.3") &&
    HistoryRow.Describe([]) == "Assessment context unavailable." &&
    HistoryRow.ExecutionOf(findings) == "Execution mode unrecorded",
    "Historical execution context must be based on the saved evidence, including missing metadata.");
var scopeComparison = EvidencePresentation.Compare(HistoryRow.From(new(a, quickHistory)), HistoryRow.From(new(b, fullHistory)));
Require(scopeComparison.Contains("Configuration differs") && scopeComparison.Contains("Coverage") &&
    !scopeComparison.Contains("Previously verified observation changed"),
    "Different execution scopes must not be reported as regressions.");
Require(EvidenceRow.From(findings[2]).Context.Contains("Requested:") &&
    EvidenceRow.From(new("Component", Verdict.PASS, "", Component: "schannel.dll")).Name.Contains("schannel.dll"),
    "Visible rows must identify TLS test profiles and component names.");
var metadata = System.Diagnostics.FileVersionInfo.GetVersionInfo(typeof(DesktopViewModel).Assembly.Location);
Require(ProductIdentity.Name == "QUANTICO" && metadata.ProductName == ProductIdentity.Name &&
    metadata.CompanyName == ProductIdentity.Company && metadata.LegalCopyright == ProductIdentity.Copyright &&
    ProductIdentity.Author == "Rui Ferreira" && ProductIdentity.License == "MIT" &&
    ProductIdentity.LicenseText.Contains("THE SOFTWARE IS PROVIDED") &&
    ProductIdentity.NoticesText.Contains("HarfBuzzSharp"),
    "Desktop metadata and embedded offline notices must use the approved product identity.");
Console.WriteLine("Desktop dependency, presentation and branding tests passed (14 checks).");
