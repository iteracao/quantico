using System.Text.Json.Serialization;

namespace Quantico;

public enum Verdict
{
    PASS, FAIL, NOT_SUPPORTED, NOT_ENABLED, PREREQUISITE_MISSING,
    ACCESS_DENIED, INCOMPATIBLE, SKIPPED, INCONCLUSIVE
}

public enum ReadinessLevel { Available, Registered, Enabled, Operational, Interoperable }

public sealed record Finding(string Test, Verdict Status, string Detail, string? Algorithm = null,
    string? Level = null, string? Origin = null, string? Group = null, string? CipherSuite = null,
    string? NativeError = null, string? Oid = null, string? Component = null, string? ComponentVersion = null,
    string? ClientHelloCipherSuites = null, string? SupportedGroups = null, string? SignatureAlgorithms = null,
    string? SignatureAlgorithmsCert = null, string? EventIds = null, string? PeerSignature = null, string? Protocol = null, string? Variant = null,
    string? RequestedSignature = null, string? AdvertisedProtocols = null,
    string? NegotiatedProtocol = null, string? NegotiatedCipherSuite = null,
    string? NegotiatedGroup = null, string? NegotiatedSignature = null,
    string? Provider = null, string? TlsClient = null, string? TlsServer = null,
    string? TrustContext = null, string? TrustResult = null, string? Recovery = null,
    string? AssessmentId = null, string? ApplicationVersion = null, string? ApplicationBuild = null,
    string? StartedUtc = null, string? CompletedUtc = null, string? DurationMs = null,
    string? OsBuild = null, string? Architecture = null,
    string? ServerProtocol = null, string? ServerCipherSuite = null, string? HandshakeConfirmation = null,
    string? CapturedCipherSuite = null, string? CapturedClientCipherSuites = null,
    string? OpenSslErrorCategory = null, string? OpenSslErrorCodes = null,
    string? RunMode = null, string? ExecutionMode = null, string? RunCompletion = null,
    string? WindowsEdition = null, string? StoreScope = null)
{
    [JsonIgnore]
    public ReadinessLevel? Readiness => Enum.TryParse<ReadinessLevel>(Level, out var level) ? level : null;
}
