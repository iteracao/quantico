# Shared assessment engine

The .NET 10 solution at **src/Quantico.slnx** contains the existing executable, the shared library, and the assessment tests. The root executable project retains its filename and assembly name for compatibility with the PowerShell scripts, the packaged apphost, and existing dotnet invocations.

| Project | Responsibility |
| --- | --- |
| Quantico.Core | Public contracts and application services. Internally owns Windows CNG and Schannel probes, OpenSSL and its isolated worker, evidence management, dashboards, and fail-closed export. |
| QuantumDiagnostics | Parses CLI arguments, renders console and menu output, binds Ctrl+C, prompts for setup consent, and adapts the legacy native commands and worker entry point. |
| Quantico.AssessmentTests | Existing regression and integration checks plus direct API tests and an assembly dependency assertion. |

The CLI depends on the library. There is no dependency from the library back to the CLI or to System.Console. Windows, OpenSSL, and reporting stay in one library because the existing flows share findings and probe lifecycle. Their internal directories identify the responsibilities without imposing a separate assembly for each subsystem.

## Using the application API

Reference Quantico.Core and use the Quantico namespace. A host can construct or register AssessmentApplication in its container of choice. Supply identity from the host assembly and, optionally, the entry point of a trusted packaged QUANTICO executable that implements the isolated worker protocol. The enabled assessment operations execute directly in the library. The worker process exists solely to isolate the OpenSSL control.

~~~csharp
using Quantico;

var application = new AssessmentApplication(
    ApplicationIdentity.FromAssembly(typeof(Host).Assembly),
    new OpenSslWorkerHost(packagedQuanticoPath));

var workspace = new AssessmentWorkspace(dataDirectory, openSslPath);
var progress = new Progress<AssessmentProgress>(HandleProgress);
var inventory = await application.DiagnoseAsync(workspace, progress, cancellationToken);

var result = await application.AssessAsync(
    new AssessmentRequest(workspace, AssessmentMode.Quick),
    progress, cancellationToken);

var history = application.Reports.History(workspace.Directory);
var latest = history.Count == 0 ? null : application.Reports.Read(history[0]);
~~~

DiagnoseAsync returns provider, dependency, storage, and loopback findings. InitializeWorkspaceAsync accepts consent or a typed authorization callback supplied by the host. AssessAsync accepts Quick or Full and returns findings, status, report locations, and the separate sanitized export result. Full machine scope requires MachineKeysAuthorized and an elevated Windows process. The library never elevates the caller. If no worker host is supplied, the isolated OpenSSL-server controls record an unmet prerequisite and other probes can continue.

Progress carries typed stage, finding, certificate-profile, and TLS-case updates. Profile indices are one-based. TLS cases can appear as immediate progress and subsequently as findings. Use the returned findings as the final evidence because later steps can correlate events or add cleanup details. The current mode and stage let a host render planned work. Cancellation before the probes propagates as OperationCanceledException. Cancellation during full probes preserves completed evidence and returns Cancelled when a report can be written. Recovery remains an explicit operation and reports both removed and retained leases.

History exposes local assessment and dashboard paths for comparison. Report reads and exports are local filesystem operations. ExportLatest and ExportEvidence use the same allowlist and overwrite protection as the CLI. Keep local findings private and use the sanitized export when sharing. A future desktop app can use the typed results, progress and consent callbacks without launching the CLI for assessment or parsing its output.

The evidence schemas, CLI exit codes and OpenSSL worker protocol remain compatible. QNT-023 is still an unresolved research finding. The engine does not broaden cryptographic support, change existing system configuration, or upload evidence.

## Desktop host

Quantico.Desktop consumes the public API directly. Hosts using the current engine coordinate assessment and recovery with a workspace lock. They can opt out of OpenSSL discovery via AssessmentWorkspace.OpenSslEnabled. OpenSslWorkerEntry exposes the bounded child-process protocol for a host executable. [Desktop architecture and validation](Desktop.md)
