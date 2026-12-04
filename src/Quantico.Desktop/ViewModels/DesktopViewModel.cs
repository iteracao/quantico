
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
    private string theme = "System";
    private bool nativeOnly;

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
    public string Workspace { get => workspace; set => Update(ref workspace, value); }
    public string? OpenSsl { get => openssl; set => Update(ref openssl, value); }
    public string Theme { get => theme; set => Update(ref theme, value); }
    public bool NativeOnly { get => nativeOnly; set => Update(ref nativeOnly, value); }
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
    private string system = "Windows environment discovery";
    public string SystemDescription { get => system; private set => Update(ref system, value); }
    private string stage = "Ready";
    public string Stage { get => stage; private set => Update(ref stage, value); }
    private string elapsed = "00:00:00";
    public string Elapsed { get => elapsed; private set => Update(ref elapsed, value); }
    private string context = "Choose an assessment to collect evidence.";
    public string Context { get => context; private set => Update(ref context, value); }
    private string assessmentSummary = "No assessment selected";
    public string AssessmentSummary { get => assessmentSummary; private set => Update(ref assessmentSummary, value); }
    private string dependency = "Checking local prerequisites.";
    public string Dependency { get => dependency; private set => Update(ref dependency, value); }
    private string reportLocation = "No report selected.";
    public string ReportLocation { get => reportLocation; private set => Update(ref reportLocation, value); }

    public ObservableCollection<string> Events { get; } = [];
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
        SystemDescription = result.Findings.FirstOrDefault(x => x.Test == "System")?.Detail ?? "Windows environment";
        Dependency = NativeOnly
            ? "Native-only mode selected. OpenSSL interoperability cases will be unavailable."
            : result.OpenSslCompatible
                ? $"Compatible OpenSSL {result.OpenSslVersion}."
                : result.OpenSslVersion is { } outdated
                    ? $"OpenSSL {outdated} is incompatible. Native assessments can run. Choose OpenSSL 3.5+ in Settings."
                    : "OpenSSL 3.5+ is unavailable. Native assessments can run. Choose a trusted installation in Settings.";
        StatusBar = $"Local execution  ·  {(result.OpenSslCompatible ? $"OpenSSL {result.OpenSslVersion}" : "Native only")}  ·  {(result.IsElevated ? "Administrator token" : "Standard user")}";
        State = writable ? "Assessment engine ready" : WorkspaceNeedsConsent ? "Workspace setup requires your consent" : "Workspace unavailable";
        Environment.Load((result.OpenSslExecutable is { } path
            ? environmentFindings.Append(new Finding("OpenSSL executable", Verdict.PASS, path))
            : environmentFindings).Select(EvidenceRow.From));
        Notify(nameof(CanUseMachineKeys));
        Notify(nameof(WorkspaceNeedsConsent));
        if (ask && WorkspaceNeedsConsent)
            await SetUpAsync(input, token);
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
        State = "Assessment running";
        Stage = "Environment discovery";
        Context = "Waiting for probe progress.";
        var input = WorkspaceInput;
        var progress = new Progress<AssessmentProgress>(HandleProgress);
        var request = new AssessmentRequest(input, mode, machine ? LaboratoryKeyScope.Machine : LaboratoryKeyScope.CurrentUser, machine);
        var result = await Task.Run(() => app.AssessAsync(request, progress, token), token);
        RefreshFindings(result.Findings);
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
        AssessmentSummary = EvidencePresentation.Counts(result.Findings);
        ReportLocation = result.Report?.Directory ?? "No report was written.";
        if (result.Report is { } entry)
        {
            Displayed = await Task.Run(() => HistoryRow.From(app.Reports.Read(entry)));
            Notify(nameof(Displayed));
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
                AddEvent($"{tls.TlsServer} · {tls.Algorithm} · {tls.Group} · {tls.CipherSuite} · {tls.Status}");
                break;
            case AssessmentProgressKind.Finding when value.Finding is { } finding:
                AddEvent($"{finding.Test} · {finding.Algorithm ?? finding.Component} · {finding.Status}");
                break;
        }
    }

    private void AddEvent(string entry)
    {
        if (Events.Count == 300)
            Events.RemoveAt(0);
        Events.Add(entry);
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
                    "Local evidence could not be read.", []);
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
        AssessmentSummary = row is null ? "No assessment selected" : $"{row.Label}  ·  {row.Duration}\n{row.Summary}";
        ReportLocation = row?.Entry.Directory ?? "No report selected.";
        RefreshFindings(row?.Findings ?? []);
    }

    private void RefreshFindings(IReadOnlyList<Finding> items)
    {
        findings = items;
        Cards = EvidencePresentation.Cards(findings);
        Controls = EvidencePresentation.Controls(findings);
        Findings.Load(findings.Where(f => f.Test != "AssessmentMetadata").Select(EvidenceRow.From));
        Tls.Load(findings.Where(EvidencePresentation.IsTls).Select(EvidenceRow.From));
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

public sealed class EvidenceBrowser : INotifyPropertyChanged
{
    private IReadOnlyList<EvidenceRow> all = [];
    private string search = "";
    private string sort = "Name";
    private EvidenceRow? selected;
    public event PropertyChangedEventHandler? PropertyChanged;
    public string[] Sorts { get; } = ["Name", "Context", "Classification"];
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
        Rows = all.Where(row => terms.All(term => row.Search.Contains(term, StringComparison.OrdinalIgnoreCase)))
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
        string Key(ReadinessRow row) => sort switch { "Scope" => row.Scope, "Operational verdict" => row.Operational, _ => row.Name };
        Rows = all.Where(row => terms.All(term => row.Detail.Contains(term, StringComparison.OrdinalIgnoreCase)))
            .OrderBy(Key, StringComparer.CurrentCultureIgnoreCase).ToArray();
        Selected = null;
        PropertyChanged?.Invoke(this, new(nameof(Rows)));
        PropertyChanged?.Invoke(this, new(nameof(Count)));
    }
}
