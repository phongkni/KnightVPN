# Fix 1 - .NET Framework 4.7.2 certificate handle

Fixed error:

`CryptographicException: m_safeCertContext is an invalid handle.`

Cause: the certificate object supplied by `SslStream`'s validation callback may wrap a native SChannel certificate context owned by the TLS layer. The original Phase 0 code retained that object and read it after the callback, where its native handle could already be invalid.

Fix: copy the certificate DER bytes inside the callback, then construct an independent `X509Certificate2` owned by `KerioTlsConnection`. The owned certificate is disposed together with the connection.
