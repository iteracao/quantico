using System.Reflection;

namespace Quantico;

/// <summary>Version and source revision of the application hosting the assessment engine.</summary>
public sealed record ApplicationIdentity(string Version, string Revision)
{
    public string ShortRevision => Revision.Length > 12 ? Revision[..12] : Revision;
    public string BuildLabel => $"{ProductIdentity.Name} {Version} | build {ShortRevision}";
    public string FullBuildLabel => $"{ProductIdentity.Name} {Version} | build {Revision}";

    public static ApplicationIdentity FromAssembly(Assembly assembly)
    {
        string value = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? assembly.GetName().Version?.ToString(3) ?? "unavailable";
        var parts = value.Split('+', 2);
        return new(parts[0], parts.Length == 2 && parts[1].Length >= 7 && parts[1].All(Uri.IsHexDigit)
            ? parts[1] : "unavailable");
    }
}

/// <summary>Process entry point with support for QUANTICO's isolated OpenSSL worker protocol.</summary>
public sealed record OpenSslWorkerHost(string Executable, string? ManagedEntryPoint = null);

/// <summary>Local workspace and optional explicit OpenSSL selection.</summary>
public sealed record AssessmentWorkspace(string Directory, string? OpenSslPath = null, bool OpenSslEnabled = true);

public enum AssessmentMode { Quick, Full }
public enum LaboratoryKeyScope { CurrentUser, Machine }
public enum AssessmentStatus
{
    Success = 0,
    AdverseFindings = 1,
    AuthorizationRequired = 2,
    PrerequisiteUnavailable = 3,
    SanitizedReportFailed = 4,
    Cancelled = 130
}
public enum AssessmentStage { Discovery, Probes, Reporting }
public enum AssessmentProgressKind { StageStarted, Finding, CertificateProfile, OpenSslControl, TlsCase }

/// <summary>Structured progress. Profile indices are one-based; TLS findings carry their own verdict.</summary>
public sealed record AssessmentProgress(AssessmentStage Stage, AssessmentProgressKind Kind,
    Finding? Finding = null, string? Algorithm = null, string? Origin = null, int? Index = null, int? Total = null);

public enum AuthorizationOperation { InitializeWorkspace }
/// <summary>A host can explain the operation and present a consent prompt without elevating the engine.</summary>
public sealed record AuthorizationRequest(AuthorizationOperation Operation, string WorkspaceDirectory);

/// <summary>Machine key scope requires explicit consent and an elevated Windows process.</summary>
public sealed record AssessmentRequest(AssessmentWorkspace Workspace, AssessmentMode Mode,
    LaboratoryKeyScope KeyScope = LaboratoryKeyScope.CurrentUser, bool MachineKeysAuthorized = false);

public sealed record EnvironmentResult(AssessmentStatus Status, IReadOnlyList<Finding> Findings,
    bool WorkspaceWritable, bool LoopbackAvailable, bool OpenSslCompatible, Version? OpenSslVersion, bool IsElevated, string? OpenSslExecutable = null);
public sealed record WorkspaceResult(AssessmentStatus Status, EnvironmentResult Environment, string? Directory);
public sealed record RecoveryResult(AssessmentStatus Status, int Removed, int Retained);
public sealed record AssessmentResult(AssessmentStatus Status, IReadOnlyList<Finding> Findings,
    AssessmentHistoryEntry? Report = null, ExportResult? SanitizedExport = null);

/// <summary>Locally discovered files. A null optional path indicates that the corresponding file does not exist.</summary>
public sealed record AssessmentHistoryEntry(string Id, string Directory, string EvidencePath,
    string? LocalHtmlPath, string? TlsMatrixPath, string? SanitizedHtmlPath);
public sealed record SavedAssessment(AssessmentHistoryEntry Entry, IReadOnlyList<Finding> Findings);
public enum ExportStatus { Success, Blocked, NoAssessment }
public sealed record ExportResult(ExportStatus Status, string? Destination = null, int RecordCount = 0);
