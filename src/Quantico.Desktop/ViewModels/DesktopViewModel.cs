
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using Avalonia.Threading;
using Quantico;

namespace Quantico.Desktop;

public sealed class DesktopViewModel : INotifyPropertyChanged
{
    private readonly AssessmentApplication app;
    private readonly DesktopOptions options;
    private readonly Func<string, string, Task<bool>> confirm;
    private readonly DispatcherTimer timer;
    private readonly Stopwatch clock = new();
    private CancellationTokenSource? cancellation;
    private IReadOnlyList<Finding> findings = [];
    private IReadOnlyList<Finding> environmentFindings = [];
    private bool ready;
    private bool writable;
    private bool idle = true;
    private string workspace = "";
    private string? openssl;
    private string theme = DesktopPreferences.DefaultTheme;
    private bool nativeOnly = true;

    internal DesktopViewModel(AssessmentApplication app, DesktopOptions options, Func<string, string, Task<bool>> confirm)
    {
        this.app = app;
        this.options = options;
        this.confirm = confirm;
        timer = new DispatcherTimer(TimeSpan.FromMilliseconds(250), DispatcherPriority.Background, (_, _) =>
        {
            if (clock.IsRunning)
                Elapsed = clock.Elapsed.ToString(@"hh\:mm\:ss");
        });
        timer.Start();
        Cards = EvidencePresentation.Cards([]);
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    private void Notify([CallerMemberName] string? property = null) =>
        PropertyChanged?.Invoke(this, new(property));
    private void Update<T>(ref T field, T value, [CallerMemberName] string? property = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
            return;
        field = value;
        Notify(property);
    }

    public string Build => app.Identity.BuildLabel;
    public string AboutProduct => ProductIdentity.Description;
    public string AboutAttribution => $"Original author: {ProductIdentity.Author}\nDeveloped and maintained by {ProductIdentity.Company}\n{ProductIdentity.Copyright}";
    public string AboutStatus => $"{ProductIdentity.License} License | {ProductIdentity.DevelopmentStatus}";
    public string AboutLicense { get; } = ProductIdentity.LicenseText;
    public string AboutNotices { get; } = ProductIdentity.NoticesText;
    public string Workspace { get => workspace; set => Update(ref workspace, value); }
    public string? OpenSsl { get => openssl; set => Update(ref openssl, value); }
    public string Theme { get => theme; set => Update(ref theme, value); }
    public bool NativeOnly
    {
        get => nativeOnly;
        set
        {
            if (value == nativeOnly)
                return;
            Update(ref nativeOnly, value);
            SetOpenSslConfiguration(null);
        }
    }
    public string[] Themes { get; } = ["System", "Light", "Dark"];
    public bool Idle { get => idle; private set { Update(ref idle, value); Notify(nameof(CanAssess)); Notify(nameof(Busy)); } }
    public bool Busy => !Idle;
    public bool CanAssess => Idle && ready && writable;
    public bool CanUseMachineKeys { get; private set; }
    public bool WorkspaceNeedsConsent { get; private set; }
    private string state = "Discovering the environment…";
    public string State { get => state; private set => Update(ref state, value); }
    private string statusBar = "Local execution";
    public string StatusBar { get => statusBar; private set => Update(ref statusBar, value); }
    private string stage = "Ready";
    public string Stage { get => stage; private set => Update(ref stage, value); }
    private string elapsed = "00:00:00";
    public string Elapsed { get => elapsed; private set => Update(ref elapsed, value); }
    private string context = "Choose an assessment to collect evidence.";
    public string Context { get => context; private set => Update(ref context, value); }
    private IReadOnlyList<VerdictLabel> verdictCounts = [];
    public IReadOnlyList<VerdictLabel> VerdictCounts { get => verdictCounts; private set => Update(ref verdictCounts, value); }

    private string selectedContext = "No assessment selected.";
    public string SelectedContext { get => selectedContext; private set => Update(ref selectedContext, value); }

    private IReadOnlyList<VerdictLabel> tlsCounts = [];
    public IReadOnlyList<VerdictLabel> TlsCounts { get => tlsCounts; private set => Update(ref tlsCounts, value); }
    private string tlsCoverage = "No TLS cases recorded.";
    public string TlsCoverage { get => tlsCoverage; private set => Update(ref tlsCoverage, value); }
    private OpenSslNotice dependency = new("Checking local prerequisites.");
    public OpenSslNotice Dependency { get => dependency; private set => Update(ref dependency, value); }
    private string reportLocation = "No report selected.";
    public string ReportLocation { get => reportLocation; private set => Update(ref reportLocation, value); }

    public ObservableCollection<LiveObservation> Events { get; } = [];
    public IReadOnlyList<ReadinessCard> Cards { get; private set; }
    public IReadOnlyList<ControlSummary> Controls { get; private set; } = [];
    public ObservableCollection<HistoryRow> History { get; } = [];
    public HistoryRow? Selected { get; set; }
    public HistoryRow? CompareWith { get; set; }
    public HistoryRow? Displayed { get; private set; }
    private string comparison = "Select two assessments to compare their evidence.";
    public string Comparison { get => comparison; private set => Update(ref comparison, value); }

    public EvidenceBrowser Environment { get; } = new();
    public EvidenceBrowser Tls { get; } = new();
    public EvidenceBrowser Findings { get; } = new();
    public AlgorithmBrowser Algorithms { get; } = new();
    private AssessmentWorkspace WorkspaceInput => new(Workspace, string.IsNullOrWhiteSpace(OpenSsl) ? null : OpenSsl, !NativeOnly);

    internal Task InitializeAsync() => Execute(async token =>
    {
        var settings = await Task.Run(() => DesktopPreferences.Load(options), token);
        Workspace = settings.Workspace;
        OpenSsl = settings.OpenSsl;
        Theme = settings.Theme;
        NativeOnly = settings.NativeOnly;
        await DiscoverAsync(token, ask: true);
        await LoadHistoryAsync(token);
        if (History.Count > 0)
            Show(History[0]);
    });

    internal Task RefreshAsync() => Execute(async token =>
    {
        await DiscoverAsync(token, ask: false);
        await LoadHistoryAsync(token);
        Show(History.FirstOrDefault());
    });

    internal Task SaveSettingsAsync() => Execute(async token =>
    {
        var settings = new DesktopPreferences(Workspace, OpenSsl, Theme, NativeOnly);
        if (!options.TemporaryPreferences)
            await Task.Run(settings.Save, token);
        await DiscoverAsync(token, ask: false);
        await LoadHistoryAsync(token);
        Show(History.FirstOrDefault());
    });

    private async Task DiscoverAsync(CancellationToken token, bool ask)
    {
        var input = WorkspaceInput;
        if (string.IsNullOrWhiteSpace(input.Directory))
        {
            writable = false;
            ready = false;
            State = "Select a workspace in Settings.";
            return;
        }

        Stage = "Environment discovery";
        ready = false;
        var result = await Task.Run(() => app.DiagnoseAsync(input, cancellationToken: token), token);
        bool exists = await Task.Run(() => Directory.Exists(input.Directory), token);
        environmentFindings = result.Findings;
        writable = result.WorkspaceWritable && exists;
        WorkspaceNeedsConsent = result.WorkspaceWritable && !exists;
        CanUseMachineKeys = result.IsElevated;
        ready = true;
        SetOpenSslConfiguration(result.Findings.FirstOrDefault(x => x.Test == "OpenSSL"));
        State = writable ? "Assessment engine ready" : WorkspaceNeedsConsent ? "Workspace setup requires your consent" : "Workspace unavailable";
        Environment.Load((result.OpenSslExecutable is { } path
            ? environmentFindings.Append(new Finding("OpenSSL executable", Verdict.PASS, path))
            : environmentFindings).Select(EvidenceRow.From));
        Notify(nameof(CanUseMachineKeys));
        Notify(nameof(WorkspaceNeedsConsent));
        if (ask && WorkspaceNeedsConsent)
            await SetUpAsync(input, token);
    }

    private void SetOpenSslConfiguration(Finding? discovery, bool completedFullRun = false)
    {
        Dependency = NativeOnly
            ? OpenSslNotice.From(discovery ?? new("OpenSSL", Verdict.SKIPPED, ""), completedFullRun)
            : discovery is null ? new("OpenSSL enabled. Refresh diagnostics or start an assessment to check availability.")
                : OpenSslNotice.From(discovery);
        string peerStatus = NativeOnly ? "Native only" : discovery?.Status switch
        {
            Verdict.PASS => $"OpenSSL {discovery.ComponentVersion}",
            Verdict.PREREQUISITE_MISSING or Verdict.INCOMPATIBLE => "OpenSSL unavailable",
            _ => "OpenSSL enabled"
        };
        StatusBar = $"Local execution | {peerStatus} | {(CanUseMachineKeys ? "Administrator token" : "Standard user")}";
    }

    internal Task SetupAsync() => Execute(async token => await SetUpAsync(WorkspaceInput, token));

    private async Task SetUpAsync(AssessmentWorkspace input, CancellationToken token)
    {
        if (!await confirm("Create local workspace", $"Allow QUANTICO to create this local workspace?\n\n{input.Directory}"))
        {
            State = "Workspace creation declined";
            return;
        }
        var result = await Task.Run(() => app.InitializeWorkspaceAsync(input, authorized: true, cancellationToken: token), token);
        writable = result.Status == AssessmentStatus.Success;
        WorkspaceNeedsConsent = !writable;
        Notify(nameof(WorkspaceNeedsConsent));
        State = writable ? "Assessment engine ready" : "Workspace could not be created";
    }

    internal Task AssessAsync(AssessmentMode mode, bool machine = false) => Execute(async token =>
    {
        if (!ready || !writable)
        {
            State = "Create or select a writable workspace first.";
            return;
        }
        if (machine && (!CanUseMachineKeys || !await confirm("Authorize temporary machine keys",
            "Use the elevated Windows token to create temporary, QUANTICO-owned machine-scope keys for this full assessment? Cleanup will remove owned laboratory resources.")))
        {
            State = "Machine-key assessment was not authorized";
            return;
        }
        Events.Clear();
        Show(null);
        State = "Assessment running";
        Stage = "Environment discovery";
        Context = "Waiting for probe progress.";
        Dependency = new("Checking assessment prerequisites.");
        var input = WorkspaceInput;
        var progress = new Progress<AssessmentProgress>(HandleProgress);
        var request = new AssessmentRequest(input, mode, machine ? LaboratoryKeyScope.Machine : LaboratoryKeyScope.CurrentUser, machine);
        var result = await Task.Run(() => app.AssessAsync(request, progress, token), token);
        RefreshFindings(result.Findings);
        SetOpenSslConfiguration(result.Findings.FirstOrDefault(finding => finding.Test == "OpenSSL"),
            completedFullRun: mode == AssessmentMode.Full && result.Report is not null &&
                result.Status != AssessmentStatus.Cancelled);
        State = result.Status switch
        {
            AssessmentStatus.Success => "Assessment completed",
            AssessmentStatus.AdverseFindings => "Assessment completed with diagnostic findings",
            AssessmentStatus.PrerequisiteUnavailable when result.Report is not null => "Assessment completed with prerequisite limitations",
            AssessmentStatus.PrerequisiteUnavailable => "Assessment unavailable. " + (result.Findings.FirstOrDefault()?.Detail ?? "Review the findings."),
            AssessmentStatus.Cancelled => "Assessment cancelled · completed evidence retained",
            AssessmentStatus.SanitizedReportFailed => "Local evidence saved · sanitized report blocked",
            _ => "Assessment authorization required"
        };
        Stage = result.Status == AssessmentStatus.Cancelled ? "Cancelled" : "Finished";
        const string resultsGuide = "Open Algorithms for readiness by variant, Findings for individual observations, or Reports to open or export the saved run.";
        Context = result.Report is null
            ? "Open Findings to review the available observations. No report was saved for this run."
            : result.Status == AssessmentStatus.Cancelled
                ? "Partial results are available. " + resultsGuide
                : mode == AssessmentMode.Quick
                    ? resultsGuide + " Quick assessments do not run TLS interoperability tests."
                    : resultsGuide + (input.OpenSslEnabled
                        ? " Open TLS matrix for interoperability results and any prerequisite limitations."
                        : " OpenSSL interoperability was skipped (native only).");
        VerdictCounts = EvidencePresentation.Counts(result.Findings);
        ReportLocation = result.Report?.Directory ?? "No report was written.";
        SelectedContext = HistoryRow.Describe(result.Findings);
        if (result.Report is { } entry)
        {
            Displayed = await Task.Run(() => HistoryRow.From(app.Reports.Read(entry)));
            Notify(nameof(Displayed));
            SelectedContext = Displayed.Context;
            await LoadHistoryAsync(CancellationToken.None);
        }
    });

    private void HandleProgress(AssessmentProgress value)
    {
        if (!clock.IsRunning)
            return;
        switch (value.Kind)
        {
            case AssessmentProgressKind.StageStarted:
                Stage = value.Stage switch
                {
                    AssessmentStage.Discovery => "Environment discovery",
                    AssessmentStage.Probes => "Assessment probes",
                    _ => "Writing local and sanitized reports"
                };
                break;
            case AssessmentProgressKind.CertificateProfile:
                int complete = (value.Index ?? 1) - 1;
                Context = $"{value.Origin} · {value.Algorithm} · {complete} completed, {(value.Total ?? 0) - complete - 1} pending after this profile";
                AddEvent(Context);
                break;
            case AssessmentProgressKind.OpenSslControl:
                Context = $"OpenSSL controls · {value.Algorithm}";
                AddEvent(Context);
                break;
            case AssessmentProgressKind.TlsCase when value.Finding is { } tls:
                AddEvent($"{tls.TlsServer} · {tls.Algorithm} · {tls.Group} · {tls.CipherSuite}", tls.Status);
                break;
            case AssessmentProgressKind.Finding when value.Finding is { } finding:
                AddEvent($"{finding.Test} · {finding.Algorithm ?? finding.Component}", finding.Status);
                break;
        }
    }

    private void AddEvent(string entry, Verdict? status = null)
    {
        if (Events.Count == 300)
            Events.RemoveAt(0);
        Events.Add(new(entry, status));
    }

    private async Task LoadHistoryAsync(CancellationToken token)
    {
        var folder = Workspace;
        var rows = await Task.Run(() => app.Reports.History(folder).Select(entry =>
        {
            token.ThrowIfCancellationRequested();
            try { return HistoryRow.From(app.Reports.Read(entry)); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                return new HistoryRow(entry, entry.Id, "Unavailable", "Unavailable", "Unavailable",
                    [new("Local evidence could not be read.", null)], []);
            }
        }).ToArray(), token);
        History.Clear();
        foreach (var row in rows)
            History.Add(row);
    }

    internal void Show(HistoryRow? row)
    {
        Displayed = row;
        Notify(nameof(Displayed));
        VerdictCounts = row?.Summary ?? [];
        SelectedContext = row?.Context ?? "No assessment selected.";
        ReportLocation = row?.Entry.Directory ?? "No report selected.";
        RefreshFindings(row?.Findings ?? []);
    }

    private void RefreshFindings(IReadOnlyList<Finding> items)
    {
        findings = items;
        Cards = EvidencePresentation.Cards(findings);
        Controls = EvidencePresentation.Controls(findings);
        var tls = findings.Where(AssessmentPresentation.IsTls).ToArray();
        TlsCounts = EvidencePresentation.Counts(tls);
        TlsCoverage = tls.Length == 0 ? "No TLS cases recorded." : $"{tls.Length} recorded TLS cases | {tls.Count(f => f.Status == Verdict.PASS)} verified";
        var observations = findings.Where(f => f.Test != "AssessmentMetadata")
            .Select(f => (IsTls: AssessmentPresentation.IsTls(f), Row: EvidenceRow.From(f))).ToArray();
        Findings.Load(observations.Select(observation => observation.Row));
        Tls.Load(observations.Where(observation => observation.IsTls).Select(observation => observation.Row));
        Algorithms.Load(ReadinessRow.From(findings));
        Notify(nameof(Cards));
        Notify(nameof(Controls));
    }

    internal Task CompareAsync() => Execute(async token =>
    {
        var earlier = CompareWith;
        var later = Selected;
        if (earlier is not null && later is not null)
            Comparison = await Task.Run(() => EvidencePresentation.Compare(earlier, later), token);
    });

    internal Task ExportAsync(string destination) => Execute(async token =>
    {
        var entry = Displayed?.Entry;
        if (entry is null)
            return;
        var result = await Task.Run(() => app.Reports.ExportEvidence(entry.EvidencePath, destination), token);
        State = result.Status == ExportStatus.Success ? $"Sanitized export saved · {result.RecordCount} records"
            : "Export blocked. Choose a new destination and supported format.";
    });

    internal Task OpenAsync(string? path) => Execute(async token =>
    {
        if (path is null)
        {
            State = "This report is unavailable for the selected assessment.";
            return;
        }
        await Task.Run(() =>
        {
            using var process = Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        }, token);
    });

    internal Task RecoverAsync() => Execute(async token =>
    {
        if (!await confirm("Recover laboratory resources", "Recover abandoned QUANTICO-owned laboratory keys in this workspace? Existing reports will be preserved."))
            return;
        var input = WorkspaceInput;
        var result = await Task.Run(() => app.Recover(input), token);
        State = result.Status == AssessmentStatus.Success ? $"Recovery complete · {result.Removed} removed"
            : $"Recovery unavailable or incomplete · {result.Retained} retained. Check for an active operation.";
    });

    internal void Cancel()
    {
        if (cancellation is { IsCancellationRequested: false } active)
        {
            State = "Cancelling · waiting for cleanup";
            active.Cancel();
        }
    }

    private async Task Execute(Func<CancellationToken, Task> operation)
    {
        if (!Idle)
            return;
        Idle = false;
        using var source = new CancellationTokenSource();
        cancellation = source;
        clock.Restart();
        Elapsed = "00:00:00";
        try { await operation(source.Token); }
        catch (OperationCanceledException) when (source.IsCancellationRequested)
        {
            State = "Operation cancelled";
            Stage = "Cancelled";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or
            System.Text.Json.JsonException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            State = "Operation unavailable. Check workspace access, report format, and dependencies.";
            Stage = "Unavailable";
        }
        finally
        {
            clock.Stop();
            Elapsed = clock.Elapsed.ToString(@"hh\:mm\:ss");
            cancellation = null;
            Idle = true;
        }
    }

    internal void StopClock() => timer.Stop();
}

public sealed record LiveObservation(string Text, Verdict? Status)
{
    public bool Passed => AssessmentPresentation.StatusTone(Status) == "pass";
    public bool Bad => AssessmentPresentation.StatusTone(Status) == "error";
    public bool Warning => AssessmentPresentation.StatusTone(Status) == "warning";
}

public sealed class EvidenceBrowser : INotifyPropertyChanged
{
    private IReadOnlyList<EvidenceRow> all = [];
    private string search = "";
    private string sort = "Name";
    private string filter = "All";
    private EvidenceRow? selected;
    public event PropertyChangedEventHandler? PropertyChanged;
    public string[] Sorts { get; } = ["Name", "Context", "Classification"];
    public string[] Filters { get; } = ["All", "Successful", "Failures and incompatibilities", "Unsupported or disabled",
        "Inconclusive", "Dependencies and skips", "Recovered"];
    public string Filter { get => filter; set { filter = value; Apply(); } }
    public string Search { get => search; set { search = value; Apply(); } }
    public string Sort { get => sort; set { sort = value; Apply(); } }
    public EvidenceRow? Selected { get => selected; set { selected = value; PropertyChanged?.Invoke(this, new(nameof(Selected))); } }
    public IReadOnlyList<EvidenceRow> Rows { get; private set; } = [];
    public string Count => $"{Rows.Count} of {all.Count} observations";
    internal void Load(IEnumerable<EvidenceRow> rows) { all = rows.ToArray(); Apply(); }

    private void Apply()
    {
        var terms = search.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        string Key(EvidenceRow row) => sort switch { "Context" => row.Context, "Classification" => row.Status, _ => row.Name };
        bool Matches(EvidenceRow row) => filter switch
        {
            "Successful" => row.Verdict == Verdict.PASS,
            "Failures and incompatibilities" => row.Verdict is Verdict.FAIL or Verdict.INCOMPATIBLE or Verdict.ACCESS_DENIED,
            "Unsupported or disabled" => row.Verdict is Verdict.NOT_SUPPORTED or Verdict.NOT_ENABLED,
            "Inconclusive" => row.Verdict == Verdict.INCONCLUSIVE,
            "Dependencies and skips" => row.Verdict is Verdict.PREREQUISITE_MISSING or Verdict.SKIPPED,
            "Recovered" => row.Recovered,
            _ => true
        };
        Rows = all.Where(Matches).Where(row => terms.All(term => row.Search.Contains(term, StringComparison.OrdinalIgnoreCase)))
            .OrderBy(Key, StringComparer.CurrentCultureIgnoreCase).ToArray();
        Selected = null;
        PropertyChanged?.Invoke(this, new(nameof(Rows)));
        PropertyChanged?.Invoke(this, new(nameof(Count)));
    }
}

public sealed class AlgorithmBrowser : INotifyPropertyChanged
{
    private IReadOnlyList<ReadinessRow> all = [];
    private string search = "";
    private string sort = "Algorithm";
    private ReadinessRow? selected;
    public event PropertyChangedEventHandler? PropertyChanged;
    public string[] Sorts { get; } = ["Algorithm", "Scope", "Operational verdict"];
    public string Search { get => search; set { search = value; Apply(); } }
    public string Sort { get => sort; set { sort = value; Apply(); } }
    public ReadinessRow? Selected { get => selected; set { selected = value; PropertyChanged?.Invoke(this, new(nameof(Selected))); } }
    public IReadOnlyList<ReadinessRow> Rows { get; private set; } = [];
    public string Count => $"{Rows.Count} of {all.Count} evidence scopes";
    internal void Load(IEnumerable<ReadinessRow> rows) { all = rows.ToArray(); Apply(); }

    private void Apply()
    {
        var terms = search.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        string Key(ReadinessRow row) => sort switch { "Scope" => row.Scope, "Operational verdict" => row.Operational.Text, _ => row.Name };
        Rows = all.Where(row => terms.All(term => row.Detail.Contains(term, StringComparison.OrdinalIgnoreCase)))
            .OrderBy(Key, StringComparer.CurrentCultureIgnoreCase).ToArray();
        Selected = null;
        PropertyChanged?.Invoke(this, new(nameof(Rows)));
        PropertyChanged?.Invoke(this, new(nameof(Count)));
    }
}
