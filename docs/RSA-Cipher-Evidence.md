# RSA TLS cipher evidence

The QUANTICO 1.1.0 baseline showed RSA AES-128 cases with OpenSSL's client transcript reporting `0x1301` and both server APIs reporting `0x1302`. Follow-up runs on Windows build 26300.10075 with OpenSSL 3.5.3 reproduced this on Schannel and isolated OpenSSL servers.

| Evidence for requested RSA AES-128 | Observation |
| --- | --- |
| OpenSSL client command | `-ciphersuites TLS_AES_128_GCM_SHA256` |
| OpenSSL `-msg` transcript | The ClientHello listed `0x1301` and the ServerHello selected `0x1301`. |
| Independent loopback relay, same connection | The client offered `0x1302,0x1303,0x1301` and the server selected `0x1302`. |
| Server API | Schannel through `SslStream.NegotiatedCipherSuite` and OpenSSL through `SSL_CIPHER_get_protocol_id` both reported `0x1302`. |
| Separate OpenSSL `-trace` run against the worker | The client trace and summary reported AES-128 while the server API reported AES-256. |

The captured ClientHello explains why the observed server selection could be AES-256. The capture agrees with the server APIs, which locates the reporting discrepancy between the client transcript and the bytes relayed on loopback. The upstream cause of that divergence remains unverified. These observations cannot establish an OpenSSL or Microsoft defect.

The stricter evidence check also surfaced an offer discrepancy on this host's RSA AES-256 trials despite agreement on the selected cipher. Those trials can also be inconclusive. The packaged acceptance test uses corroborated ECDSA AES-256 controls and checks that conflicting RSA evidence cannot pass. It sets no expected RSA AES-128 pass rate.

Run the packaged acceptance script described in the README. In its local JSON, compare `ClientHelloCipherSuites`, `CapturedClientCipherSuites`, `NegotiatedCipherSuite`, `CapturedCipherSuite` and `ServerCipherSuite` for the same case. The relay saves these decoded identifiers without writing packet captures or key material to disk.
