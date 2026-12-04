namespace Quantico;

/// <summary>Shared presentation rules for evidence rendered by the desktop and HTML reports.</summary>
public static class AssessmentPresentation
{
    public static string StatusTone(Verdict? verdict) => verdict switch
    {
        Verdict.PASS => "pass",
        Verdict.FAIL or Verdict.INCOMPATIBLE or Verdict.ACCESS_DENIED or Verdict.PREREQUISITE_MISSING => "error",
        Verdict.INCONCLUSIVE or Verdict.NOT_SUPPORTED or Verdict.NOT_ENABLED or Verdict.SKIPPED => "warning",
        _ => "neutral"
    };

    public static string Family(string algorithm) => algorithm.StartsWith("ML-DSA", StringComparison.Ordinal) ? "ML-DSA" :
        algorithm.StartsWith("ML-KEM", StringComparison.Ordinal) ? "ML-KEM" : algorithm;

    public static bool IsTls(Finding finding) => finding.Test is "TlsHandshake" or "TlsProtocol";
    public static string Decode(string field, string value, string empty)
    {
        if (value.Length == 0)
            return empty;
        if (field == "OpenSslErrorCodes")
            return string.Join(", ", value.Split(',').Select(id => id + (id switch
            {
                "0x0A0000C1" => " (no shared cipher)",
                "0x0A000076" => " (no suitable signature algorithm)",
                _ => ""
            })));
        if (field == "NativeError")
            return string.Join(", ", value.Split(',').Select(id => id + (id.ToUpperInvariant() switch
            {
                "0X80090331" => " (SEC_E_ALGORITHM_MISMATCH)",
                "0X8009030D" => " (SEC_E_UNKNOWN_CREDENTIALS)",
                "0X8009030E" => " (SEC_E_NO_CREDENTIALS)",
                "0X80090016" => " (NTE_BAD_KEYSET)",
                "0X80090010" or "0X80070005" => " (access denied)",
                "0X80090029" => " (operation not supported)",
                "0X00002746" => " (connection reset)",
                "0X00000000" => " (success)",
                _ => ""
            })));
        var names = TlsWire.ForField(field);
        return names is null ? value : string.Join(", ", value.Split(',').Select(id =>
            names.TryGetValue(id, out var name) ? $"{name} ({id})" : id));
    }

}
