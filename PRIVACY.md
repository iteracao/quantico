# Privacy model

Privacy is a design requirement for QUANTICO. Diagnostic evidence and shareable reports have different purposes and storage boundaries. Native probes and the TLS matrix operate locally. Raw evidence may identify machines, accounts, certificates, and test processes. Keep it in the local results directory. A shareable report is a newly generated projection of that evidence.

## Produce a local shareable report

~~~powershell
$app = '.\bin\Release\net10.0\QuantumDiagnostics.dll'
New-Item -ItemType Directory -Force .\public-reports
dotnet $app --export-public .\local-evidence\matrix.csv .\public-reports\matrix.json
~~~

Replace the input with the path to your evidence. Use `.csv`, `.json`, `.md`, `.html` or `.htm`, or `.txt` for the output. The matrix runner also accepts an explicit `-PublicReportPath` and uses the same sanitization path. The destination directory must exist. Export never overwrites an existing destination, and a blocked export does not leave a report at the destination. The source remains untouched. The command writes a file to the selected destination and has no upload function. Choose a local, non-synced destination when the report should remain on the machine. Sharing requires a separate user action.

## Input schema

The exporter accepts the matrix CSV and other structured reports with the same field names. JSON can contain an array of cases or an object whose only field is `Cases`. CSV requires a header row. Plain text uses tab-separated columns. Markdown must be a single pipe table with a header and plain `---` separators. HTML accepts an XML-compatible table with header and data rows using plain `th` and `td` cells. The table can be wrapped in `html/body`. Arbitrary prose, free-form logs, rich HTML, and unknown fields are blocked. Re-export a dashboard from its structured JSON, since the dashboard HTML is a presentation rather than an input table. Existing evidence formats such as full TLS traces and standalone event dumps remain local.

Allowed case fields cover algorithm and authentication names, groups, suites, handshake results, exit and error codes, event IDs, ClientHello code points, cryptographic OIDs, component names and versions, and protocol versions. Values use narrowly scoped grammars. Add new algorithms or report fields through an explicit schema change and tests. A raw diagnostic error becomes a generic `probe-error` marker. Known identity, path, address, process, and certificate metadata fields are omitted. An unexpected field cannot pass through as prose.

JSON cases can include `Events` as an array of objects with numeric `EventId` and known private metadata fields, or `WindowsEventXml` as a Windows Event XML string. Only the event ID is projected. Nested payloads, security and execution details, arbitrary properties, binary data, messages, and other metadata stay out of public reports. XML parsing disallows DTD processing and external resources. New matrix runs record matched event IDs and local timing metadata without persisting raw Windows event payloads.

## Guarantees and limits

- Certificate thumbprints and key-container identifiers in designated fields are mapped to sequential `cert-1` and `key-1` aliases. Identical values, compared case-insensitively, reuse their alias within one export. Certificate and container aliases have separate namespaces. The mapping is transient and never exported.
- Aliases express order and equality within one report. They carry no stable identity across reports. Row order, rare configurations, component versions, error codes, and results can still permit correlation using outside knowledge. The report is pseudonymized, with no claim of statistical anonymity.
- The module scans safe projected cells and the serialized document before writing. Unknown fields, unsupported values, suspicious identifier fields, ambiguous version strings, unsupported structures, and parse failures block export. Known private subtrees are discarded without copying their content to the output.
- The exporter does not retrieve private keys, passwords, credentials, or tokens. Native signing uses Windows key handles and never exports key material. Never supply secret-bearing evidence files to the exporter. Source files are read locally for projection, and diagnostics deliberately avoid printing parser messages or rejected values.
- The final scanner is defense in depth. Its patterns cannot recognize every conceivable secret or identity. Field allowlists and constrained rendering are the primary boundary. Review a shareable report before releasing it.

## Repository safeguards

Generated evidence, local shareable reports, credential files, and build artifacts are ignored. The build workflow runs synthetic privacy tests and checks tracked files for evidence paths and common credential signatures. It does not publish artifacts or reports. Ignore rules and automated scans cannot guarantee that a manually renamed or force-added file is safe. Review the staged diff and confirm the exact publication set before pushing.

## Automated assessment

The loopback relay holds bounded TLS record data in memory during each handshake. It retains only decoded protocol identifiers in reports. The native OpenSSL worker returns a bounded set of numeric error codes and a fixed category. Error queue text, source file paths, provider data and worker stderr are excluded from both local and shareable reports.

Acceptance JSON and HTML summarize test outcomes, durations, package checksums, and the source revision. Store fingerprints, key names, process IDs, and ports are kept out of those summaries. A retained temporary workspace can contain package files, browser profiles, and detailed local logs or assessment evidence. Keep it private. The hosted checks do not attach acceptance workspaces or reports to workflow runs.

The workspace separates machine-specific assessment JSON, HTML, and CSV under `local-evidence` from sanitized copies under `public-reports`. `quantico export` projects the latest structured assessment using the same fail-closed exporter. Public reports retain test names, verdicts, certificate origin, provider and endpoint roles, readiness levels, requested, advertised and negotiated TLS parameters, trust context, cleanup outcomes, and event IDs. The sanitized dashboard retains only allowlisted run mode, execution mode and completion values. It omits exact UTC timestamps and the original assessment identifier. It emits a fresh report identifier and a duration rounded down to seconds. Free-form implementation details and local prerequisites stay in the local report. This does not guarantee anonymity. Reports are written locally and require a separate user action to share.

New assessments omit account names, SIDs, existing certificate contents, process identifiers, and raw Windows event bodies. Process and time are used transiently for event correlation. A CNG lease contains only a randomly named tool-owned key reference and its intended scope. OpenSSL-generated private material transits a local pipe for immediate import, with transient buffers cleared. Assessment evidence and manifests contain no private key material, password, or token. The assessment does not upload data.

## Desktop data

The desktop app stores user-selected workspace and OpenSSL paths and appearance preferences locally. It reads private historical reports in place and routes public exports through the same fail-closed projection. Acceptance reports, browser profiles, screenshots and package outputs remain local. [Desktop guide](docs/Desktop.md)
