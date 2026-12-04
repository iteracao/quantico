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
    algorithms.Rows.Any(row => row.Operational == "PASS" && row.Registered == "—"), "Readiness evidence and missing levels must remain distinct.");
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
Console.WriteLine("Desktop dependency and presentation tests passed (6 checks).");
