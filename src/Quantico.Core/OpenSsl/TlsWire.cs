internal static class TlsWire
{
    internal static readonly Dictionary<string, string> Protocols = new()
    {
        ["0x0303"] = "TLS 1.2", ["0x0304"] = "TLS 1.3"
    };
    internal static readonly Dictionary<string, string> Ciphers = new()
    {
        ["0x1301"] = "TLS_AES_128_GCM_SHA256", ["0x1302"] = "TLS_AES_256_GCM_SHA384",
        ["0x1303"] = "TLS_CHACHA20_POLY1305_SHA256", ["0xC02F"] = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        ["0x00FF"] = "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"
    };
    internal static readonly Dictionary<string, string> Groups = new()
    {
        ["0x0017"] = "secp256r1", ["0x0018"] = "secp384r1", ["0x0019"] = "secp521r1",
        ["0x001D"] = "X25519", ["0x001E"] = "X448", ["0x0100"] = "ffdhe2048", ["0x0101"] = "ffdhe3072",
        ["0x11EC"] = "X25519MLKEM768"
    };
    internal static readonly Dictionary<string, string> Signatures = new()
    {
        ["0x0401"] = "rsa_pkcs1_sha256", ["0x0501"] = "rsa_pkcs1_sha384", ["0x0601"] = "rsa_pkcs1_sha512",
        ["0x0403"] = "ecdsa_secp256r1_sha256", ["0x0503"] = "ecdsa_secp384r1_sha384", ["0x0603"] = "ecdsa_secp521r1_sha512",
        ["0x0804"] = "rsa_pss_rsae_sha256", ["0x0805"] = "rsa_pss_rsae_sha384", ["0x0806"] = "rsa_pss_rsae_sha512",
        ["0x0904"] = "mldsa44", ["0x0905"] = "mldsa65", ["0x0906"] = "mldsa87"
    };

    internal static Dictionary<string, string>? ForField(string field) => field switch
    {
        "NegotiatedProtocol" or "ServerProtocol" or "AdvertisedProtocols" => Protocols,
        "NegotiatedCipherSuite" or "ServerCipherSuite" or "CapturedCipherSuite" or "ClientHelloCipherSuites" or
            "CapturedClientCipherSuites" => Ciphers,
        "NegotiatedGroup" or "SupportedGroups" => Groups,
        "NegotiatedSignature" or "SignatureAlgorithms" or "SignatureAlgorithmsCert" => Signatures,
        _ => null
    };
}
