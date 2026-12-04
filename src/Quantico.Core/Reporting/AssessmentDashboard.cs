using Quantico;
using System.Net;
using System.Text;

internal static class AssessmentDashboard
{
    private static readonly string[] Levels = ["Available", "Registered", "Enabled", "Operational", "Interoperable"];
    private static readonly string[] EnvironmentTests =
    [
        "AssessmentMetadata", "System", "Runtime", "OpenSSL", "Component", "WindowsUpdates", "WindowsConfiguration",
        "PeerCapabilities", "Identity", "Storage", "Loopback", "Provider", "CertificateStore", "AssessmentMode"
    ];

    internal static string Render(IReadOnlyList<Dictionary<string, string>> rows, bool sanitized)
    {
        var html = new StringBuilder(16000);
        html.Append("""
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'">
            <title>QUANTICO readiness assessment</title>
            <style>
            :root{color-scheme:light;--surface:#fff;--paper:#edf2f7;--ink:#17263a;--sub:#43546a;--rule:#d8e1eb;--nav:#102d47;--accent:#007767}
            *{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
            header{background:var(--nav);color:#fff;padding:2.5rem max(1.25rem,calc((100vw - 1300px)/2))}
            h1{font-size:clamp(1.8rem,4vw,2.8rem);line-height:1.13;margin:.25rem 0}.brand{letter-spacing:.18em;font-weight:700;color:#9be5d2}
            main{max-width:1340px;margin:auto;padding:1.4rem}section{background:var(--surface);border:1px solid var(--rule);border-radius:12px;padding:1.2rem;margin-bottom:1.2rem}
            h2{margin:0 0 .45rem;font-size:1.25rem}p{margin:.45rem 0 .85rem}.muted{color:var(--sub)}
            nav{display:flex;flex-wrap:wrap;gap:.45rem 1rem;margin:0 0 1.15rem}a{color:#075871;text-decoration-thickness:1px;text-underline-offset:3px}
            .metrics{display:flex;flex-wrap:wrap;gap:.6rem;margin:.9rem 0}.metric{border:1px solid var(--rule);border-radius:8px;padding:.65rem .85rem;min-width:9rem}
            .metric strong{display:block;font-size:1.6rem;line-height:1.1}.metric span{color:var(--sub)}
            .scroll{overflow:auto}table{border-collapse:collapse;width:100%;text-align:left}th,td{border-bottom:1px solid var(--rule);padding:.6rem;vertical-align:top}
            th{background:#e8f0f7;color:#213951;font-size:.88rem}tbody tr:nth-child(even){background:#f7f9fc}
            button{font:inherit;color:inherit;background:transparent;border:0;text-align:left;cursor:pointer;padding:0;text-decoration:underline;text-underline-offset:3px}
            label{display:block;margin-bottom:.75rem;font-weight:650}input{font:inherit;color:var(--ink);background:#fff;border:1px solid #72859b;border-radius:6px;padding:.4rem .55rem;margin-left:.45rem;max-width:95%}
            summary{cursor:pointer;color:#075871}dl{display:grid;grid-template-columns:minmax(8em,auto) 1fr;gap:.25rem .65rem;margin:.55rem 0}
            dt{font-weight:650}dd{margin:0;overflow-wrap:anywhere}.status{display:inline-block;border-radius:5px;font-weight:650;padding:.15rem .4rem;background:#e6edf5;color:#233b56}
            .pass{background:#d6f1e8;color:#005947}.warning{background:#fff0d6;color:#783e00}.error{background:#fde4e6;color:#922533}.recovered{background:#dcecff;color:#1b4370}
            .tuple{min-width:12rem;overflow-wrap:anywhere}.tuple div{margin-bottom:.2rem}.tuple small{display:block;color:var(--sub)}
            footer{padding:0 1.25rem 1.25rem;color:var(--sub)}[hidden]{display:none!important}
            @media print{body{background:white}header{color:#000;background:white;padding:1rem}nav,label{display:none}section{break-inside:avoid}.scroll{overflow:visible}}
            </style></head><body>
            <header><div class="brand">QUANTICO</div><h1>Post-quantum readiness assessment</h1>
            """);
        html.Append("<p>").Append(E(ProductIdentity.Description)).Append("</p>");
        html.Append(sanitized
            ? "<p>Shareable projection • identifiers and free-form evidence removed</p>"
            : "<p>Local technical evidence • use the sanitized report for sharing</p>");
        html.Append("""
            </header><main><nav aria-label="Report sections">
            <a href="#summary">Summary</a><a href="#environment">Environment</a><a href="#readiness">Readiness</a>
            <a href="#tls">TLS interoperability</a><a href="#cleanup">Cleanup and recovery</a><a href="#review">Diagnostic findings</a><a href="#findings">All observations</a>
            </nav><section id="summary"><h2>Executive summary</h2>
            """);
        var findings = rows.Where(row => Value(row, "Test") != "AssessmentMetadata").ToArray();
        var tls = rows.Where(row => Value(row, "Test") is "TlsHandshake" or "TlsProtocol").ToArray();
        html.Append("<div class='metrics'>");
        Metric(html, findings.Length, "Recorded observations");
        Metric(html, tls.Length, "Recorded TLS cases");
        Metric(html, tls.Count(row => Value(row, "Status") == "PASS"), "Verified TLS cases");
        Metric(html, findings.Count(row => Value(row, "Recovery") == "Recovered"), "Recovered findings");
        Metric(html, findings.Count(IsUnresolved), "Unresolved findings");
        html.Append("</div><p>");
        foreach (var verdict in findings.GroupBy(row => Value(row, "Status")).OrderBy(group => group.Key))
            StatusLabel(html, verdict.Key, verdict.Count().ToString());
        html.Append("</p>");
        if (tls.Length > 0)
        {
            html.Append("<p>TLS case counts ");
            foreach (var verdict in tls.GroupBy(row => Value(row, "Status")).OrderBy(group => group.Key))
                StatusLabel(html, verdict.Key, verdict.Count().ToString());
            html.Append("</p>");
        }
        html.Append("<p class='muted'>Counts describe recorded observations. Untested dimensions are shown in the readiness matrix.</p>");
        if (tls.Any(row => Value(row, "Status") == "PASS" && Value(row, "NegotiatedGroup") == "0x11EC" &&
            Value(row, "TlsServer") == "Schannel"))
            html.Append("<p>Schannel completed hybrid TLS with a wire-confirmed X25519MLKEM768 group in at least one tested profile.</p>");
        if (tls.Any(row => Value(row, "Algorithm") == "ML-DSA-65" && Value(row, "TlsServer") == "Schannel" &&
            Value(row, "Status") == "INCOMPATIBLE"))
            html.Append("<p>One or more Schannel ML-DSA-65 combinations were incompatible. Compare matching OpenSSL controls before attributing the result.</p>");
        if (findings.Any(row => Value(row, "Test") == "Cleanup" && IsUnresolved(row)))
            html.Append("<p>Run cleanup under the assessment account for retained key leases. Machine-scope leases require an elevated session.</p>");
        if (findings.Any(row => Value(row, "Test") == "OpenSSL" && Value(row, "Status") == "SKIPPED"))
            html.Append("<p>Native-only assessment. OpenSSL discovery and OpenSSL-dependent tests were skipped.</p>");
        if (findings.Any(row => Value(row, "Status") == "PREREQUISITE_MISSING"))
            html.Append("<p>Review the environment and skipped profiles before repeating affected tests.</p>");
        if (tls.Any(row => Value(row, "Status") == "INCONCLUSIVE"))
            html.Append("<p>Inspect missing or conflicting wire and endpoint evidence before treating an inconclusive case as interoperable.</p>");
        html.Append("<p class='muted'>The results apply to the observed environment and test profiles. Untested combinations and missing handshake evidence establish no interoperability result.</p></section>");

        Section(html, "environment", "Environment and run metadata");
        var metadata = rows.Where(row => Value(row, "Test") == "AssessmentMetadata").FirstOrDefault();
        if (metadata is not null)
            Details(html, metadata, "Run version, identifier and timing");
        StandardTable(html, rows.Where(row => EnvironmentTests.Contains(Value(row, "Test"), StringComparer.Ordinal) &&
            Value(row, "Test") != "AssessmentMetadata"), "environment-table");
        html.Append("</section>");

        Section(html, "readiness", "Cryptographic readiness");
        html.Append("<p class='muted'>Cells show scoped observations. Mixed verdicts remain separate, and blank coverage is marked untested.</p>");
        Readiness(html, findings);
        html.Append("</section>");

        Section(html, "tls", "TLS interoperability");
        if (tls.Length == 0)
            html.Append("<p>No TLS cases were recorded for this assessment.</p>");
        else
        {
            html.Append("<p class='muted'>Wire selections can appear before authentication finishes. Only PASS confirms completed, consistent negotiation.</p>");
            TlsTable(html, tls);
        }
        html.Append("</section>");

        Section(html, "cleanup", "Resource cleanup and fallback recovery");
        StandardTable(html, findings.Where(row => Value(row, "Test") == "Cleanup" || Value(row, "Recovery").Length != 0),
            "cleanup-table");
        html.Append("</section>");

        Section(html, "review", "Diagnostic findings to review");
        html.Append("<p>Consult the supporting evidence for unresolved errors, dependency limitations and inconclusive results.</p>");
        StandardTable(html, findings.Where(IsUnresolved), "review-table");
        html.Append("</section>");

        Section(html, "findings", "All technical observations");
        StandardTable(html, findings, "findings-table");
        html.Append("""
            </section></main>
            """);
        html.Append("<footer><p>").Append(E(ProductIdentity.Copyright)).Append(" | ")
            .Append(E(ProductIdentity.License)).Append(" License | ")
            .Append(E(new Uri(ProductIdentity.Repository).GetComponents(UriComponents.HostAndPort | UriComponents.Path, UriFormat.UriEscaped)))
            .Append("</p>");
        html.Append("""
            Readiness is evidence-scoped. Laboratory anchoring and default Windows or OpenSSL trust are separate observations. Unknown wire identifiers remain in hexadecimal.</footer>
            <script>
            for (const input of document.querySelectorAll('input[data-filter]')) {
              const table = document.getElementById(input.dataset.filter);
              input.addEventListener('input', () => {
                const terms = input.value.toLowerCase().trim().split(/\s+/);
                for (const row of table.tBodies[0].rows) {
                  const value = row.textContent.toLowerCase();
                  row.hidden = !terms.every(term => value.includes(term));
                }
              });
            }
            for (const button of document.querySelectorAll('th button')) {
              button.addEventListener('click', () => {
                const head = button.closest('th'), table = head.closest('table'), body = table.tBodies[0];
                const index = head.cellIndex, descending = head.getAttribute('aria-sort') === 'ascending';
                for (const item of head.parentElement.cells) item.removeAttribute('aria-sort');
                head.setAttribute('aria-sort', descending ? 'descending' : 'ascending');
                const value = row => row.cells[index].textContent.trim();
                const rows = [...body.rows].sort((a,b) => value(a).localeCompare(value(b), undefined, {numeric:true}) * (descending ? -1 : 1));
                body.append(...rows);
              });
            }
            </script></body></html>
            """);
        return html.ToString();
    }

    private static void Readiness(StringBuilder html, IEnumerable<Dictionary<string, string>> rows)
    {
        var groups = rows.Where(row => Value(row, "Algorithm").Length != 0)
            .GroupBy(row => (Algorithm: Value(row, "Algorithm"), Variant: Value(row, "Variant"),
                Origin: Value(row, "Origin"), Provider: Value(row, "Provider"), Client: Value(row, "TlsClient"), Server: Value(row, "TlsServer")))
            .OrderBy(item => AssessmentPresentation.Family(item.Key.Algorithm), StringComparer.Ordinal)
            .ThenBy(item => item.Key.Algorithm, StringComparer.Ordinal);
        StartTable(html, "readiness-table", ["Family", "Algorithm and variant", "Evidence context", .. Levels]);
        foreach (var item in groups)
        {
            html.Append("<tr>");
            Cell(html, AssessmentPresentation.Family(item.Key.Algorithm));
            Cell(html, Join(item.Key.Algorithm, item.Key.Variant));
            Cell(html, Join(item.Key.Origin, item.Key.Provider, item.Key.Client, item.Key.Server));
            foreach (var level in Levels)
            {
                var statuses = item.Where(row => Value(row, "Level") == level)
                    .GroupBy(row => Value(row, "Status")).ToArray();
                html.Append("<td>");
                if (statuses.Length == 0)
                    html.Append("<span class='muted'>Untested</span>");
                foreach (var status in statuses)
                    StatusLabel(html, status.Key, status.Count().ToString());
                html.Append("</td>");
            }
            html.Append("</tr>");
        }
        html.Append("</tbody></table></div>");
    }

    private static void TlsTable(StringBuilder html, IEnumerable<Dictionary<string, string>> rows)
    {
        StartTable(html, "tls-table", ["Algorithm", "Client → server", "Certificate / provider", "Status",
            "Requested", "Advertised", "Negotiated", "Technical details"]);
        foreach (var row in rows)
        {
            html.Append("<tr>");
            Cell(html, Join(Value(row, "Algorithm"), Value(row, "Variant")));
            Cell(html, Value(row, "TlsClient") + " → " + Value(row, "TlsServer"));
            Cell(html, Join(Value(row, "Origin"), Value(row, "Provider")));
            Badge(html, row);
            Tuple(html, row, ["Protocol", "Group", "CipherSuite", "RequestedSignature"]);
            Tuple(html, row, ["AdvertisedProtocols", "SupportedGroups", "ClientHelloCipherSuites", "SignatureAlgorithms", "SignatureAlgorithmsCert"]);
            Tuple(html, row, ["NegotiatedProtocol", "NegotiatedGroup", "NegotiatedCipherSuite", "NegotiatedSignature"]);
            html.Append("<td>");
            Details(html, row, "Evidence, trust and native status");
            html.Append("</td></tr>");
        }
        html.Append("</tbody></table></div>");
    }

    private static void StandardTable(StringBuilder html, IEnumerable<Dictionary<string, string>> source, string id)
    {
        var rows = source.ToArray();
        if (rows.Length == 0)
        {
            html.Append("<p>No observations recorded.</p>");
            return;
        }
        StartTable(html, id, ["Test", "Algorithm / component", "Status", "Technical details"]);
        foreach (var row in rows)
        {
            html.Append("<tr>");
            string test = Value(row, "Test");
            Cell(html, Join(test, Value(row, "Component"), Value(row, "StoreScope")));
            Cell(html, Join(Value(row, "Algorithm"), Value(row, "Variant"), Value(row, "ComponentVersion"),
                Value(row, "WindowsEdition"), Value(row, "OsBuild"), Value(row, "Architecture"),
                test is "CertificateStore" or "System" ? Value(row, "Detail") : ""));
            Badge(html, row);
            html.Append("<td>");
            Details(html, row, "Expand evidence");
            html.Append("</td></tr>");
        }
        html.Append("</tbody></table></div>");
    }

    private static void Tuple(StringBuilder html, Dictionary<string, string> row, string[] fields)
    {
        html.Append("<td class='tuple'>");
        foreach (var field in fields)
            html.Append("<div><small>").Append(E(Label(field))).Append("</small>")
                .Append(E(AssessmentPresentation.Decode(field, Value(row, field), "Not observed"))).Append("</div>");
        html.Append("</td>");
    }

    private static void Details(StringBuilder html, Dictionary<string, string> row, string summary)
    {
        html.Append("<details><summary>").Append(E(summary)).Append("</summary><dl>");
        foreach (var (field, value) in row.Where(item => item.Value.Length != 0))
            html.Append("<dt>").Append(E(Label(field))).Append("</dt><dd>")
                .Append(E(AssessmentPresentation.Decode(field, value, ""))).Append("</dd>");
        html.Append("</dl></details>");
    }

    private static string Label(string field) => field switch
    {
        "Origin" => "Certificate or observation origin",
        "Group" => "Requested group",
        "CipherSuite" => "Requested suite",
        "Protocol" => "Requested protocol",
        "ClientHelloCipherSuites" => "ClientHello cipher suites",
        "SupportedGroups" => "ClientHello supported groups",
        "SignatureAlgorithms" => "ClientHello signature schemes",
        "SignatureAlgorithmsCert" => "ClientHello certificate schemes",
        "AdvertisedProtocols" => "ClientHello versions",
        "DurationMs" => "Duration (ms)",
        "DurationSeconds" => "Duration (rounded seconds)",
        _ => field
    };

    private static string Value(Dictionary<string, string> row, string name) => row.GetValueOrDefault(name, "");
    private static string Join(params string[] values) => string.Join(" · ", values.Where(value => value.Length > 0));
    private static bool IsUnresolved(Dictionary<string, string> row) => Value(row, "Recovery") != "Recovered" &&
        (Value(row, "Recovery") == "Unresolved" || Value(row, "Status") is "FAIL" or "INCOMPATIBLE" or
        "INCONCLUSIVE" or "ACCESS_DENIED" or "PREREQUISITE_MISSING");
    private static string E(string value) => WebUtility.HtmlEncode(value);

    private static void Badge(StringBuilder html, Dictionary<string, string> row)
    {
        var status = Value(row, "Status");
        bool recovered = Value(row, "Recovery") == "Recovered";
        html.Append("<td>");
        StatusLabel(html, status);
        if (recovered)
            html.Append("<small> Recovered</small>");
        html.Append("</td>");
    }

    private static void StatusLabel(StringBuilder html, string status, string? count = null)
    {
        var verdict = Enum.TryParse<Verdict>(status, out var parsed) ? parsed : (Verdict?)null;
        html.Append("<span class='status ").Append(AssessmentPresentation.StatusTone(verdict)).Append("'>")
            .Append(E(status));
        if (count is not null)
            html.Append(" &times;").Append(E(count));
        html.Append("</span> ");
    }

    private static void Section(StringBuilder html, string id, string title) =>
        html.Append("<section id='").Append(id).Append("'><h2>").Append(E(title)).Append("</h2>");

    private static void Metric(StringBuilder html, int number, string label) =>
        html.Append("<div class='metric'><strong>").Append(number).Append("</strong><span>").Append(E(label)).Append("</span></div>");

    private static void Cell(StringBuilder html, string text) => html.Append("<td>").Append(E(text)).Append("</td>");

    private static void StartTable(StringBuilder html, string id, string[] columns)
    {
        html.Append("<label>Filter rows <input type='search' data-filter='").Append(id)
            .Append("' placeholder='Search this table'></label><div class='scroll'><table id='").Append(id)
            .Append("'><thead><tr>");
        foreach (var label in columns)
            html.Append("<th scope='col'><button type='button'>").Append(E(label)).Append("</button></th>");
        html.Append("</tr></thead><tbody>");
    }
}
