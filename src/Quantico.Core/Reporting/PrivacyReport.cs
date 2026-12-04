using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using Microsoft.VisualBasic.FileIO;

internal sealed class PrivacyReport
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(1);
    private static readonly string[] Columns =
    [
        "Authentication", "Certificate", "KeyContainer", "Group", "CipherSuite", "HandshakeSucceeded",
        "ClientExit", "NativeError", "EventIds", "ClientHelloCipherSuites", "SupportedGroups",
        "SignatureAlgorithms", "SignatureAlgorithmsCert", "Algorithm", "Oid", "Component", "ComponentVersion", "Protocol",
        "Test", "Status", "Level", "Origin", "PeerSignature", "Variant", "DiagnosticStatus",
        "RequestedSignature", "AdvertisedProtocols", "NegotiatedProtocol", "NegotiatedCipherSuite", "NegotiatedGroup",
        "NegotiatedSignature", "Provider", "TlsClient", "TlsServer", "TrustContext", "TrustResult", "Recovery",
        "RunMode", "ExecutionMode", "RunCompletion", "ReportId", "ApplicationVersion", "ApplicationBuild", "DurationSeconds", "OsBuild", "Architecture", "WindowsEdition", "StoreScope",
        "ServerProtocol", "ServerCipherSuite", "HandshakeConfirmation", "CapturedCipherSuite", "CapturedClientCipherSuites",
        "OpenSslErrorCategory", "OpenSslErrorCodes"
    ];

    private static readonly HashSet<string> Discard = new(StringComparer.OrdinalIgnoreCase)
    {
        "Username", "User", "Account", "Identity", "Computer", "ComputerName", "Machine", "MachineId",
        "MachineGuid", "Sid", "UserSid", "Ip", "Address", "Hostname", "IpAddress", "RemoteAddress", "LocalAddress", "ServerPid",
        "Pid", "ProcessId", "CallerProcessId", "ProcessName", "Path", "FilePath", "WorkingDirectory",
        "AssessmentId", "ReportId", "StartedUtc", "CompletedUtc", "Detail", "Subject", "Issuer", "SerialNumber", "Message", "Timestamp", "TimeCreated", "EventData", "UserData",
        "Binary", "Security", "Execution", "Correlation", "RecordId", "Properties"
    };

    private static readonly Regex Sensitive = new(
        @"(?ix) (?:-----BEGIN|\b(?:password|passwd|secret|credential|token|authorization)\s*[:=]|\bbearer\s+|" +
        @"\b(?:gh[pousr]_|github_pat_|sk-(?:proj-)?|AKIA)[a-z0-9_\-]{8,}|\beyJ[a-z0-9_\-]+\.[a-z0-9_\-]+|" +
        @"\bS-\d-(?:\d+-)+\d+\b|\b[a-f\d]{40,}\b|\b[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}\b|" +
        @"[a-z]:[\\/]|\\\\|(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])|(?:[a-f\d]{0,4}:){2,}[a-f\d]{0,4}\b|" +
        @"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})",
        RegexOptions.CultureInvariant, RegexTimeout);

    private readonly Dictionary<string, string> certificates = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> containers = new(StringComparer.OrdinalIgnoreCase);

    internal static ExportResult Export(string input, string output)
    {
        try
        {
            if (File.Exists(output) || Directory.Exists(output) || new FileInfo(input).Length > 16 * 1024 * 1024)
                throw Blocked();

            var report = new PrivacyReport();
            var rows = Read(input).Select(report.Project).ToArray();
            if (rows.Length == 0)
                throw Blocked();

            // Validate both the projected cells and the serialized document.
            foreach (var row in rows)
                foreach (var (name, value) in row)
                    if (name != "Oid")
                        Scan(value);

            string document = Render(rows, Path.GetExtension(output).ToLowerInvariant());
            // Short allowlisted OIDs can have the same spelling as IPv4 addresses.
            // Every other field has already been scanned without this exception.
            string scanDocument = document;
            foreach (var oid in rows.Select(row => row.GetValueOrDefault("Oid"))
                .OfType<string>().Where(oid => oid.Length > 0).Distinct(StringComparer.Ordinal))
                scanDocument = scanDocument.Replace(oid, "<oid>", StringComparison.Ordinal);
            Scan(scanDocument);
            WriteNew(output, document);
            return new(ExportStatus.Success, output, rows.Length);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or FormatException
            or JsonException or XmlException or ArgumentException or RegexMatchTimeoutException)
        {
            // Parser errors and paths may themselves contain sensitive data.
            return new(ExportStatus.Blocked);
        }
    }

    private static IEnumerable<Dictionary<string, JsonElement>> Read(string input)
    {
        return Path.GetExtension(input).ToLowerInvariant() switch
        {
            ".json" => ReadJson(input),
            ".csv" => ReadDelimited(input, ","),
            ".txt" => ReadDelimited(input, "\t"),
            ".md" => ReadMarkdown(input),
            ".html" or ".htm" => ReadHtml(input),
            _ => throw Blocked()
        };
    }

    private static IEnumerable<Dictionary<string, JsonElement>> ReadJson(string input)
    {
        using var root = JsonDocument.Parse(File.ReadAllText(input, new UTF8Encoding(false, true)), new JsonDocumentOptions { MaxDepth = 32 });
        var cases = root.RootElement;
        if (cases.ValueKind == JsonValueKind.Object)
        {
            var fields = ReadObject(cases);
            if (fields.Count != 1 || !fields.TryGetValue("Cases", out cases))
                throw Blocked();
        }

        if (cases.ValueKind != JsonValueKind.Array)
            throw Blocked();
        foreach (var item in cases.EnumerateArray())
            yield return ReadObject(item);
    }

    private static Dictionary<string, JsonElement> ReadObject(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object)
            throw Blocked();
        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var field in item.EnumerateObject())
            if (!result.TryAdd(field.Name, field.Value.Clone()))
                throw Blocked();
        return result;
    }

    private static IEnumerable<Dictionary<string, JsonElement>> ReadDelimited(string input, string separator)
    {
        using var parser = new TextFieldParser(input, new UTF8Encoding(false, true))
        {
            TextFieldType = FieldType.Delimited,
            HasFieldsEnclosedInQuotes = true,
            TrimWhiteSpace = false
        };
        parser.SetDelimiters(separator);
        try
        {
            var headings = parser.ReadFields() ?? throw Blocked();
            var rows = new List<Dictionary<string, JsonElement>>();
            while (!parser.EndOfData)
                rows.Add(ReadCells(headings, parser.ReadFields() ?? throw Blocked()));
            return rows;
        }
        catch (MalformedLineException)
        {
            throw Blocked();
        }
    }

    private static IEnumerable<Dictionary<string, JsonElement>> ReadMarkdown(string input)
    {
        var lines = File.ReadAllLines(input).Where(line => !string.IsNullOrWhiteSpace(line)).ToArray();
        if (lines.Length < 3)
            throw Blocked();
        var headings = SplitMarkdown(lines[0]);
        var rule = SplitMarkdown(lines[1]);
        if (rule.Length != headings.Length || rule.Any(cell => cell != "---"))
            throw Blocked();
        return lines.Skip(2).Select(line => ReadCells(headings, SplitMarkdown(line)));
    }

    private static string[] SplitMarkdown(string line)
    {
        if (!line.StartsWith('|') || !line.EndsWith('|'))
            throw Blocked();
        return line[1..^1].Split('|', StringSplitOptions.TrimEntries);
    }

    private static IEnumerable<Dictionary<string, JsonElement>> ReadHtml(string input)
    {
        using var reader = XmlReader.Create(input, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 16 * 1024 * 1024
        });
        var root = XDocument.Load(reader).Root ?? throw Blocked();
        var table = root.Name == "table" ? root : ReadHtmlTable(root);
        var rows = Children(table, "table", "tr");
        if (rows.Length < 2)
            throw Blocked();
        var headings = ReadHtmlCells(rows[0], "th");
        return rows.Skip(1).Select(row => ReadCells(headings, ReadHtmlCells(row, "td")));
    }

    private static XElement ReadHtmlTable(XElement root)
    {
        var bodies = Children(root, "html", "body");
        if (bodies.Length != 1)
            throw Blocked();
        var tables = Children(bodies[0], "body", "table");
        return tables.Length == 1 ? tables[0] : throw Blocked();
    }

    private static string[] ReadHtmlCells(XElement row, string tag)
    {
        var cells = Children(row, "tr", tag);
        if (cells.Any(cell => cell.HasAttributes || cell.HasElements || cell.Nodes().Any(node => node is not XText)))
            throw Blocked();
        return cells.Select(cell => cell.Value).ToArray();
    }

    private static XElement[] Children(XElement parent, string tag, string child)
    {
        if (parent.Name != tag || parent.HasAttributes ||
            parent.Nodes().Any(node => node is XElement element ? element.Name != child :
                node is not XText text || !string.IsNullOrWhiteSpace(text.Value)))
            throw Blocked();
        return parent.Elements().ToArray();
    }

    private static Dictionary<string, JsonElement> ReadCells(string[] headings, string[] cells)
    {
        if (headings.Length != cells.Length)
            throw Blocked();
        var row = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        for (int i = 0; i < headings.Length; i++)
            if (!row.TryAdd(headings[i], JsonSerializer.SerializeToElement(cells[i])))
                throw Blocked();
        return row;
    }

    private Dictionary<string, string> Project(Dictionary<string, JsonElement> source)
    {
        var safe = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, field) in source)
        {
            if (Discard.Contains(name))
                continue;
            if (name == "Events")
            {
                AddEventIds(safe, ReadEvents(field));
                continue;
            }
            if (name == "WindowsEventXml")
            {
                AddEventIds(safe, [ReadWindowsEventXml(Scalar(field))]);
                continue;
            }

            var value = Scalar(field);
            if (name == "EventIds")
                AddEventIds(safe, Validate(value, @"(?:[0-9]{1,6}(?:,[0-9]{1,6})*)?").Split(',', StringSplitOptions.RemoveEmptyEntries));
            else
            {
                var (key, projected) = Sanitize(name, value);
                if (!safe.TryAdd(key, projected))
                    throw Blocked();
            }
        }

        if (safe.GetValueOrDefault("Test") == "AssessmentMetadata")
            safe["ReportId"] = "report-" + Guid.NewGuid().ToString("N")[..12];

        if (!safe.Any(field => field.Value.Length != 0))
            throw Blocked();
        return safe;
    }

    private static string Scalar(JsonElement field) => field.ValueKind switch
    {
        JsonValueKind.String => field.GetString()!,
        JsonValueKind.True => "True",
        JsonValueKind.False => "False",
        JsonValueKind.Number => field.GetRawText(),
        JsonValueKind.Null => "",
        _ => throw Blocked()
    };

    private static IEnumerable<string> ReadEvents(JsonElement field)
    {
        if (field.ValueKind != JsonValueKind.Array)
            throw Blocked();
        foreach (var item in field.EnumerateArray())
        {
            var fields = ReadObject(item);
            if (!fields.TryGetValue("EventId", out var id) ||
                fields.Keys.Any(key => key != "EventId" && !Discard.Contains(key)))
                throw Blocked();
            yield return Validate(Scalar(id), @"[0-9]{1,6}");
        }
    }

    private static string ReadWindowsEventXml(string xml)
    {
        using var text = new StringReader(xml);
        using var reader = XmlReader.Create(text, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 1024 * 1024
        });
        XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
        var root = XDocument.Load(reader).Root ?? throw Blocked();
        if (root.Name != ns + "Event")
            throw Blocked();
        var id = root.Element(ns + "System")?.Element(ns + "EventID") ?? throw Blocked();
        if (id.HasElements)
            throw Blocked();
        // Windows payload trees (including Binary and attribute values) never enter the public model.
        return Validate(id.Value, @"[0-9]{1,6}");
    }

    private static void AddEventIds(Dictionary<string, string> row, IEnumerable<string> ids)
    {
        var previous = row.GetValueOrDefault("EventIds", "").Split(',', StringSplitOptions.RemoveEmptyEntries);
        row["EventIds"] = string.Join(',', previous.Concat(ids).Distinct(StringComparer.Ordinal));
    }

    private (string Key, string Value) Sanitize(string name, string value) => name switch
    {
        _ when value.Length == 0 && Columns.Contains(name, StringComparer.Ordinal) => (name, ""),
        "Thumbprint" => ("Certificate", Alias(certificates, Validate(value, "[a-fA-F0-9]{40}|[a-fA-F0-9]{64}"), "cert")),
        "KeyContainer" or "KeyContainerId" or "UniqueContainerName" when value.Length > 0 =>
            ("KeyContainer", Alias(containers, value, "key")),
        "KeyContainer" or "KeyContainerId" or "UniqueContainerName" => ("KeyContainer", ""),
        "Certificate" => (name, Alias(certificates, Validate(value, "cert-[1-9][0-9]{0,7}"), "cert")),
        "Authentication" => (name, Validate(value, "rsa|windows-mldsa|openssl-mldsa|RSA|ML-DSA-65")),
        "Group" => (name, Validate(value, "X25519|secp256r1|secp384r1|X25519MLKEM768|MLKEM512|MLKEM768|MLKEM1024")),
        "CipherSuite" => (name, Validate(value, "TLS_AES_128_GCM_SHA256|TLS_AES_256_GCM_SHA384|TLS_CHACHA20_POLY1305_SHA256|TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")),
        "Algorithm" => (name, Validate(value, "RSA|RSA-PSS|ECDSA|ECDHE|SHA-256|SHA-384|AES-GCM|ML-DSA(?:-(?:44|65|87))?|ML-KEM(?:-(?:512|768|1024))?|SLH-DSA|Composite-ML-DSA|X25519MLKEM768")),
        "Protocol" => (name, Validate(value, @"TLS 1\.[23]|Tls1[23]|TLSv1\.[23]")),
        "HandshakeSucceeded" => (name, Validate(value, "True|False|true|false").ToLowerInvariant()),
        "ClientExit" => (name, Validate(value, @"(?:-?[0-9]{1,10})?")),
        "NativeError" => (name, Validate(value, @"(?:0x[0-9a-fA-F]{8}(?:,0x[0-9a-fA-F]{8})*)?")),
        "OpenSslErrorCodes" => (name, Validate(value, @"0x[0-9A-F]{8}(?:,0x[0-9A-F]{8}){0,7}")),
        "OpenSslErrorCategory" => (name, Validate(value, "RuntimeCompatibility|Context|Identity|Socket|TlsProtocol|PeerClosed|Timeout|WorkerFailure|WorkerExit|AlgorithmRejected")),
        "ClientHelloCipherSuites" or "CapturedClientCipherSuites" or "SupportedGroups" or "SignatureAlgorithms" or "SignatureAlgorithmsCert" =>
            (name, Validate(value, @"(?:absent|0x[0-9a-fA-F]{4}(?:,0x[0-9a-fA-F]{4})*)?")),
        "Oid" => (name, ValidateOid(value)),
        "Component" => (name, Validate(value, "schannel[.]dll|ncryptsslp[.]dll|ncrypt[.]dll|ncryptprov[.]dll|bcryptprimitives[.]dll|crypt32[.]dll|symcryptk[.]dll|OpenSSL|[.]NET|Windows")),
        "ComponentVersion" => (name, Validate(value, @"[0-9]{1,5}(?:\.[0-9]{1,9}){1,3}")),
        "Test" => (name, Validate(value, "AssessmentMetadata|TlsRetry|OpenSslControl|System|Runtime|Identity|Component|CertificateStore|Provider|Loopback|OpenSSL|PeerCapabilities|Capability|WindowsUpdates|WindowsConfiguration|GroupPolicy|Storage|OidRegistration|KemRoundTrip|Signature|ClientHello|Certificate|CertificateImport|CertificateTrust|KeyGeneration|PrivateKey|EphemeralCredential|SchannelCredential|TlsProtocol|TlsHandshake|Cleanup|EventCorrelation|AssessmentMode")),
        "Status" => (name, Validate(value, "PASS|FAIL|NOT_SUPPORTED|NOT_ENABLED|PREREQUISITE_MISSING|ACCESS_DENIED|INCOMPATIBLE|SKIPPED|INCONCLUSIVE")),
        "Level" => (name, Validate(value, "Available|Registered|Enabled|Operational|Interoperable")),
        "Origin" => (name, Validate(value, "Windows|OpenSSL")),
        "PeerSignature" or "RequestedSignature" => (name, Validate(value, "rsa_pss_rsae_sha256|ecdsa_secp256r1_sha256|mldsa44|mldsa65|mldsa87")),
        "Variant" => (name, Validate(value, "SlhDsa(?:Sha2_|Shake)(?:128|192|256)[fs]|MLDsa(?:44|65|87)With(?:ECDsa(?:P256|P384|P521|BrainpoolP256r1|BrainpoolP384r1)|Ed25519|Ed448|RSA(?:2048|3072|4096)(?:Pss|Pkcs15))")),
        "AdvertisedProtocols" => (name, Validate(value, @"0x[0-9A-Fa-f]{4}(?:,0x[0-9A-Fa-f]{4})*")),
        "NegotiatedProtocol" or "NegotiatedCipherSuite" or "NegotiatedGroup" or "NegotiatedSignature" or
            "ServerProtocol" or "ServerCipherSuite" or "CapturedCipherSuite" =>
            (name, Validate(value, @"0x[0-9A-Fa-f]{4}")),
        "HandshakeConfirmation" => (name, Validate(value, "OpenSSL summary|Both Finished messages|Missing")),
        "TlsClient" or "TlsServer" => (name, Validate(value, "Schannel|OpenSSL")),
        "Provider" => (name, Validate(value, "Windows CNG|OpenSSL")),
        "TrustContext" => (name, Validate(value, "Lab custom anchor|Windows system offline|OpenSSL default")),
        "TrustResult" => (name, Validate(value, "Trusted|Untrusted|Unverified|Warning")),
        "Recovery" => (name, Validate(value, "Recovered|Unresolved")),
        "ApplicationVersion" => (name, Validate(value, @"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(?:-preview\.[0-9]{1,6})?")),
        "RunMode" => (name, Validate(value, "Quick|Full")),
        "ExecutionMode" => (name, Validate(value, @"Native only|Windows \+ OpenSSL")),
        "RunCompletion" => (name, Validate(value, "Finished|Interrupted")),
        "ApplicationBuild" => (name, Validate(value, "unavailable|[0-9A-Fa-f]{7,12}")),
        "DurationMs" => ("DurationSeconds", (long.Parse(Validate(value, "[0-9]{1,12}"),
            System.Globalization.CultureInfo.InvariantCulture) / 1000).ToString(System.Globalization.CultureInfo.InvariantCulture)),
        "DurationSeconds" => (name, Validate(value, "[0-9]{1,9}")),
        "OsBuild" => (name, Validate(value, @"[0-9]{1,7}\.[0-9]{1,7}")),
        "WindowsEdition" => (name, Validate(value,
            "Core|CoreN|CoreSingleLanguage|Professional|ProfessionalN|ProfessionalWorkstation|ProfessionalEducation|Enterprise|EnterpriseN|Education|EducationN|IoTEnterprise|EnterpriseS")),
        "StoreScope" => (name, Validate(value, "CurrentUser|LocalMachine")),
        "Architecture" => (name, Validate(value, "X64|X86|Arm64|Arm|Wasm|S390x|LoongArch64|Armv6|Ppc64le|RiscV64")),
        "DiagnosticError" => ("DiagnosticStatus", value.Length == 0 ? "" : "probe-error"),
        "DiagnosticStatus" => (name, Validate(value, "(?:probe-error)?")),
        _ => throw Blocked()
    };

    private static string ValidateOid(string value)
    {
        // Preserve registered cryptography OID namespaces. Arbitrary decimal strings can encode identifiers.
        return Validate(value, @"(?:1\.2\.840\.113549|1\.2\.840\.10045|1\.3\.101|1\.3\.132|1\.3\.6\.1\.5\.5\.7|2\.5\.29|2\.16\.840\.1\.101\.3\.4)(?:\.[0-9]{1,6}){1,7}");
    }

    private static string Validate(string value, string grammar) =>
        Regex.IsMatch(value, $@"\A(?:{grammar})\z", RegexOptions.CultureInvariant, RegexTimeout) ? value : throw Blocked();

    private static string Alias(Dictionary<string, string> aliases, string value, string prefix)
    {
        // Container names can contain machine IDs, SIDs, or paths. These strings
        // are used only for equality within this export and are never rendered.
        if (value.Length > 512 || value.Any(char.IsControl) ||
            Regex.IsMatch(value, @"(?i)-----BEGIN|(?:password|passwd|secret|credential|token|authorization)\s*[:=]|bearer\s+|github_pat_|gh[pousr]_|sk-proj-|AKIA[A-Z0-9]{16}|eyJ[a-z0-9_-]+\.[a-z0-9_-]+",
                RegexOptions.CultureInvariant, RegexTimeout))
            throw Blocked();
        if (!aliases.TryGetValue(value, out var alias))
        {
            alias = $"{prefix}-{aliases.Count + 1}";
            aliases.Add(value, alias);
        }
        return alias;
    }

    private static void Scan(string value)
    {
        if (Sensitive.IsMatch(value))
            throw Blocked();
    }

    private static string Render(Dictionary<string, string>[] rows, string extension)
    {
        if (extension is ".html" or ".htm" && rows.Any(row => row.GetValueOrDefault("Test") == "AssessmentMetadata"))
            return AssessmentDashboard.Render(rows, sanitized: true);
        var columns = Columns.Where(name => rows.Any(row => row.ContainsKey(name))).ToArray();
        var table = rows.Select(row => columns.Select(column => row.GetValueOrDefault(column, "")).ToArray()).ToArray();
        return extension switch
        {
            ".json" => JsonSerializer.Serialize(rows, new JsonSerializerOptions { WriteIndented = true }) + "\n",
            ".csv" => RenderLines(columns, table, ","),
            ".txt" => RenderLines(columns, table, "\t"),
            ".md" => string.Join('\n', new[] { MarkdownRow(columns), MarkdownRow(columns.Select(_ => "---")) }
                .Concat(table.Select(MarkdownRow))) + "\n",
            ".html" or ".htm" => new XElement("html", new XElement("body", new XElement("table",
                new XElement("tr", columns.Select(column => new XElement("th", column))),
                table.Select(row => new XElement("tr", row.Select(cell => new XElement("td", cell))))))).ToString() + "\n",
            _ => throw Blocked()
        };
    }

    private static string RenderLines(string[] columns, string[][] rows, string delimiter)
    {
        static string Quote(string cell) => "\"" + cell.Replace("\"", "\"\"") + "\"";
        return string.Join('\n', new[] { columns }.Concat(rows).Select(row => string.Join(delimiter, row.Select(Quote)))) + "\n";
    }

    private static string MarkdownRow(IEnumerable<string> cells) => "| " + string.Join(" | ", cells) + " |";

    private static void WriteNew(string path, string value)
    {
        var temporary = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(path))!, Path.GetRandomFileName());
        bool ownsTemporary = false;
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                ownsTemporary = true;
                using var writer = new StreamWriter(stream, new UTF8Encoding(false));
                writer.Write(value);
            }
            File.Move(temporary, path);
            ownsTemporary = false;
        }
        finally
        {
            if (ownsTemporary)
                File.Delete(temporary);
        }
    }

    private static FormatException Blocked() => new("Unsupported or potentially sensitive report data.");
}
