using System.Diagnostics;
using System.Runtime.Versioning;

namespace Quantico;

/// <summary>Presentation-independent entry point for QUANTICO assessments and local evidence.</summary>
public sealed class AssessmentApplication(ApplicationIdentity identity, OpenSslWorkerHost? workerHost = null)
{
    public ApplicationIdentity Identity { get; } = identity;
    public AssessmentReports Reports { get; } = new(identity);

    /// <summary>Inventories the platform, providers and dependencies without creating laboratory keys.</summary>
    public async Task<EnvironmentResult> DiagnoseAsync(AssessmentWorkspace workspace,
        IProgress<AssessmentProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return Unsupported();
        var discovery = await Discover(Normalize(workspace), false, progress, cancellationToken).ConfigureAwait(false);
        return discovery.Environment;
    }

    /// <summary>Creates a local workspace with explicit consent; leaves installed dependencies unchanged.</summary>
    public async Task<WorkspaceResult> InitializeWorkspaceAsync(AssessmentWorkspace workspace,
        bool authorized = false,
        Func<AuthorizationRequest, CancellationToken, ValueTask<bool>>? requestAuthorization = null,
        IProgress<AssessmentProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return new(AssessmentStatus.PrerequisiteUnavailable, Unsupported(), null);
        workspace = Normalize(workspace);
        var discovery = await Discover(workspace, false, progress, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (!authorized && (requestAuthorization is null || !await requestAuthorization(
            new(AuthorizationOperation.InitializeWorkspace, workspace.Directory), cancellationToken).ConfigureAwait(false)))
            return new(AssessmentStatus.AuthorizationRequired, discovery.Environment, null);
        cancellationToken.ThrowIfCancellationRequested();
        if (!discovery.Environment.WorkspaceWritable)
            return new(AssessmentStatus.PrerequisiteUnavailable, discovery.Environment, null);
        Directory.CreateDirectory(workspace.Directory);
        return new(AssessmentStatus.Success, discovery.Environment, workspace.Directory);
    }

    /// <summary>Runs a quick or full assessment. Cancellation during probes preserves completed evidence.</summary>
    public async Task<AssessmentResult> AssessAsync(AssessmentRequest request,
        IProgress<AssessmentProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return new(AssessmentStatus.PrerequisiteUnavailable, []);
        bool quick = request.Mode == AssessmentMode.Quick;
        bool machine = request.KeyScope == LaboratoryKeyScope.Machine;
        if (machine && (quick || !request.MachineKeysAuthorized))
            return new(AssessmentStatus.AuthorizationRequired, []);
        var workspace = Normalize(request.Workspace);
        FileStream? active = null;
        try
        {
            if (Directory.Exists(workspace.Directory))
                active = WorkspaceOperation.Open(workspace.Directory);
        }
        catch (IOException error) when (WorkspaceOperation.IsBusy(error))
        {
            return BusyWorkspace();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // Discovery records workspace accessibility using the existing evidence model.
        }
        using var existingOperation = active;
        var started = DateTimeOffset.UtcNow;
        var timer = Stopwatch.StartNew();
        var discovery = await Discover(workspace, machine, progress, cancellationToken).ConfigureAwait(false);
        var findings = discovery.Engine.Findings;
        var environment = discovery.Environment;
        FileStream? createdOperation = null;
        if (existingOperation is null && environment.WorkspaceWritable)
        {
            try
            {
                Directory.CreateDirectory(workspace.Directory);
                createdOperation = WorkspaceOperation.Open(workspace.Directory);
            }
            catch (IOException error) when (WorkspaceOperation.IsBusy(error))
            {
                return BusyWorkspace();
            }
        }
        using var ownedOperation = createdOperation;
        bool keyScopeAvailable = !machine || environment.IsElevated;
        if (!keyScopeAvailable)
            findings.Add(new("KeyGeneration", Verdict.ACCESS_DENIED,
                "Temporary machine keys require an elevated session. Rerun elevated or omit --machine-keys."));

        progress?.Report(new(AssessmentStage.Probes, AssessmentProgressKind.StageStarted));
        bool interrupted = false;
        if (quick)
            findings.Add(new("AssessmentMode", Verdict.SKIPPED, "Quick mode does not generate keys or negotiate laboratory handshakes."));
        else
        {
            try
            {
                await discovery.Engine.RunFull(environment.WorkspaceWritable && keyScopeAvailable, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                interrupted = true;
                findings.Add(new("AssessmentMode", Verdict.INCONCLUSIVE,
                    "Assessment interrupted. The report contains completed findings and cleanup observations only."));
            }
        }

        if (!environment.WorkspaceWritable)
            return new(interrupted ? AssessmentStatus.Cancelled : AssessmentStatus.PrerequisiteUnavailable, findings.ToArray());

        progress?.Report(new(AssessmentStage.Reporting, AssessmentProgressKind.StageStarted));
        var (entry, export) = Reports.Write(workspace.Directory, findings, started, timer.ElapsedMilliseconds,
            request.Mode, workspace.OpenSslEnabled, interrupted);
        var status = interrupted ? AssessmentStatus.Cancelled :
            export.Status != ExportStatus.Success ? AssessmentStatus.SanitizedReportFailed :
            !quick && ((workspace.OpenSslEnabled && !environment.OpenSslCompatible) || !environment.LoopbackAvailable || !keyScopeAvailable)
                ? AssessmentStatus.PrerequisiteUnavailable :
            findings.Any(item => item.Recovery != "Recovered" &&
                item.Status is Verdict.FAIL or Verdict.INCOMPATIBLE or Verdict.ACCESS_DENIED)
                ? AssessmentStatus.AdverseFindings : AssessmentStatus.Success;
        return new(status, findings.ToArray(), entry, export);
    }

    /// <summary>Recovers abandoned keys recorded in the given workspace and preserves assessment files.</summary>
    public RecoveryResult Recover(AssessmentWorkspace workspace)
    {
        if (!OperatingSystem.IsWindows())
            return new(AssessmentStatus.PrerequisiteUnavailable, 0, 0);
        string directory = Normalize(workspace).Directory;
        if (!Directory.Exists(directory))
            return new(AssessmentStatus.Success, 0, 0);
        try
        {
            using var operation = WorkspaceOperation.Open(directory);
            var (removed, retained) = LabKeyLease.Recover(Path.Combine(directory, "key-leases"));
            return new(retained == 0 ? AssessmentStatus.Success : AssessmentStatus.PrerequisiteUnavailable, removed, retained);
        }
        catch (IOException error) when (WorkspaceOperation.IsBusy(error))
        {
            return new(AssessmentStatus.PrerequisiteUnavailable, 0, 0);
        }
    }

    private static AssessmentResult BusyWorkspace() => new(AssessmentStatus.PrerequisiteUnavailable,
        [new("Storage", Verdict.PREREQUISITE_MISSING, "Another assessment or recovery is using this workspace.")]);

    private static AssessmentWorkspace Normalize(AssessmentWorkspace workspace) =>
        workspace with { Directory = Path.GetFullPath(workspace.Directory) };

    private static EnvironmentResult Unsupported() => new(AssessmentStatus.PrerequisiteUnavailable,
        [new("System", Verdict.NOT_SUPPORTED, "Windows is required for native assessment.")], false, false, false, null, false);

    [SupportedOSPlatform("windows")]
    private async Task<(EnvironmentResult Environment, ReadinessEngine Engine)> Discover(AssessmentWorkspace workspace,
        bool machine, IProgress<AssessmentProgress>? progress, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        progress?.Report(new(AssessmentStage.Discovery, AssessmentProgressKind.StageStarted));
        var checks = new Prerequisites();
        await checks.Inspect(workspace.OpenSslPath, token, workspace.OpenSslEnabled).ConfigureAwait(false);
        var storage = CheckStorage(workspace.Directory);
        checks.Findings.Add(storage);
        var engine = new ReadinessEngine(checks, Path.Combine(workspace.Directory, "key-leases"), machine, workerHost, progress);
        engine.Discover();
        foreach (var finding in checks.Findings)
            progress?.Report(new(AssessmentStage.Discovery, AssessmentProgressKind.Finding, finding));
        bool writable = storage.Status == Verdict.PASS;
        return (new(writable && checks.Loopback && (!workspace.OpenSslEnabled || checks.OpenSsl.Compatible) ? AssessmentStatus.Success : AssessmentStatus.PrerequisiteUnavailable,
            checks.Findings.ToArray(), writable, checks.Loopback, checks.OpenSsl.Compatible, checks.OpenSsl.Version,
            checks.Role == "Elevated", checks.OpenSsl.Path), engine);
    }

    private static Finding CheckStorage(string path)
    {
        try
        {
            if (File.Exists(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
                throw new IOException("Invalid workspace.");
            var parent = new DirectoryInfo(path);
            while (!parent.Exists && parent.Parent is not null)
                parent = parent.Parent;
            using var probe = new FileStream(Path.Combine(parent.FullName, Path.GetRandomFileName()),
                FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
            probe.WriteByte(0);
            return new("Storage", Verdict.PASS, "The workspace or its nearest existing parent is writable.");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return new("Storage", error is UnauthorizedAccessException ? Verdict.ACCESS_DENIED : Verdict.PREREQUISITE_MISSING,
                "The local workspace is unavailable. Use --data-dir with a writable local folder.");
        }
    }
}
