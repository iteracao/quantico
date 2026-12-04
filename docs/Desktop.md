# QUANTICO Desktop

The portable desktop app runs on Windows x64. Launch Quantico.Desktop.exe from an extracted package. The framework-dependent package uses the .NET 10 x64 runtime. The self-contained package includes the runtime. QUANTICO's assessment engine uses Windows CNG and Schannel. OpenSSL 3.5 or later is optional and is never bundled.

## Architecture and technology

The desktop project uses .NET 10, Avalonia Desktop and Fluent Theme 12.1.4, and view models backed by typed Quantico.Core contracts. Avalonia provides Windows UI Automation, DPI-aware layouts, and system theme integration. The app builds its native navigation, lists and dialogs directly. The shared engine supplies assessments, status classifications, history, cleanup, and privacy export. There is no dependency on the CLI project. The executable also has a dedicated worker entry point used only in an isolated child process.

## Navigation

| Section | Purpose |
| --- | --- |
| Overview | Read the selected assessment's context, evidence-scoped readiness, recorded verdict counts and TLS control profiles. The status bar describes the current configuration. |
| Assessment | Run quick or full probes, follow typed progress, and cancel. A temporary machine-key assessment requires an already elevated Windows token and separate consent. |
| Environment | Inspect Windows, providers, runtime, certificate and loopback infrastructure, servicing, Schannel, workspace and OpenSSL observations. |
| Algorithms | Filter and sort the five readiness levels within each evidence scope. Select a row to expand native evidence. |
| TLS matrix and Findings | Search by protocol, implementation, provider, algorithm, or verdict. Select an observation to inspect requested and observed fields, failure evidence, or recovery. |
| History | Reopen local assessments and compare diagnostic scope, environment and recorded verdicts. |
| Reports | Open local HTML, JSON and TLS CSV, or ask Core for a sanitized export in a new destination. |
| Settings | Change workspace, select a trusted OpenSSL binary, choose a theme, refresh diagnostics, or recover owned abandoned keys. |

The initial screen discovers the environment and asks before creating the selected workspace. New profiles use Dark and Native only. Saved preferences are honored. Amber identifies intentionally excluded OpenSSL tests and red identifies a requested OpenSSL installation that is unavailable or incompatible. The right pane scrolls while navigation stays in place. History derives date, configuration, build, duration and completion from saved evidence. Older reports show unrecorded fields where evidence cannot establish a value. Configurations or profiles that differ between runs are flagged during comparison. Findings such as incompatible or inconclusive are scientific observations. QNT-023 remains unresolved.

## Reading and comparing results

The selected assessment context comes from saved evidence. The status bar reports the current configuration. Windows + OpenSSL is the configured mode, and the OpenSSL environment result separately records whether a compatible installation was available. Older reports may lack mode or completion metadata. A completed run can include skipped, unsupported, or inconclusive observations.

The five readiness levels describe different properties. An operational signing result establishes a result for the tested operation and scope. TLS interoperability requires a verified peer exchange. Recorded TLS cases include profiles that were inconclusive or skipped. Neither observation counts nor verified TLS counts are a readiness percentage. Compare equivalent profiles when investigating changes. Laboratory and system trust results remain separately scoped.

The Settings page includes About QUANTICO with the exact app build, authorship, corporate attribution, development status, and complete offline MIT text. Third-party acknowledgements are also available offline. Opening GitHub is an explicit action.

## Safety and integration

QNT-030 uses an exclusive OS file handle in each workspace. The empty lock file persists so releasing a workspace cannot race another process opening it. Upgraded CLI and desktop use the same boundary. A busy workspace returns a scoped status. The existing per-key ownership and lease checks also remain active. Use regular local filesystem workspaces and keep the lock file in place.

QNT-031 handles cancellation exceptions and partial results. A window close requests cancellation and waits for work to finish. QNT-032 dispatches filesystem access, discovery, assessment, history loading, export and recovery to background work. Only presentation changes run on the GUI dispatcher.

QNT-033 uses the packaged desktop executable as the worker entry point. The worker runs in a separate process, verifies the chosen OpenSSL runtime version, and uses the existing bounded pipe protocol. OpenSSL libraries come from the trusted installation chosen by the user.

Preferences record workspace, OpenSSL selection and theme locally. No report is transmitted automatically. User-selected report locations and settings stay private. Each sanitized export uses the shared fail-closed projection and refuses an existing output.

## Build and validate

Run from the checkout in PowerShell.

~~~powershell
dotnet build src/Quantico.slnx -c Release -warnaserror
dotnet run --project tests/DesktopTests -c Release --no-build
.\Build-DesktopDistribution.ps1
.\Build-DesktopDistribution.ps1 -SelfContained
$packages = @(Get-ChildItem dist/quantico-desktop-*.zip | ForEach-Object FullName)
.\tests\Test-DesktopAcceptance.ps1 -Package $packages
.\tests\Test-DesktopAcceptance.ps1 -Package $packages -OpenSsl $opensslPath
~~~

The desktop acceptance script checks exact build ID, ZIP hashes and package layout, including exclusion of debug symbols and local evidence. Functional checks drive the extracted application through Windows UI Automation. Supply a compatible trusted OpenSSL path for live worker and TLS cases. Supply -NonInteractive to explicitly skip GUI checks in a service session, or -Screenshot with a local PNG destination to capture the actual Overview. Acceptance JSON and retained logs stay local. Desktop machine-key acceptance can be performed by launching a package from an already elevated administrator terminal and selecting **Authorize machine-key assessment** on the Assessment page.

The independently reviewed Phase III baseline at d2451f6 passed 43 CLI and 10 desktop acceptance checks on both portable package types. The Release build completed with zero warnings and errors. Visual review covered Dark and Light on a Windows desktop at 250% display scaling, plus an offline sanitized HTML render. Repeat the commands above to validate a later revision and retain the generated checksums and test summaries locally.

Use Settings to correct invalid paths, create a workspace, or run native-only if installation capabilities are missing. Hosted acceptance can report skips for an unavailable interactive desktop. No macOS or Linux assessment support is offered.
