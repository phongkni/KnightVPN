using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;

namespace KnightVPN.Protocol
{
    public sealed class KerioTlsConnection : IDisposable
    {
        private const int DefaultTlsAttempts = 5;
        private readonly TcpClient _tcpClient;
        private readonly SslStream _tls;
        // Receive state is preserved across socket read timeouts. This matters on
        // .NET Framework/SslStream because a timeout can occur after part of a
        // Kerio frame has already been consumed from the TLS stream.
        private readonly byte[] _receiveHeader = new byte[KerioProtocol.HeaderLength];
        private int _receiveHeaderCount;
        private byte[] _receivePayload;
        private int _receivePayloadCount;
        private byte _receiveFrameType;
        private bool _disposed;

        private KerioTlsConnection(TcpClient tcpClient, SslStream tls)
        {
            _tcpClient = tcpClient;
            _tls = tls;
        }

        public X509Certificate2 RemoteCertificate { get; private set; }
        public int TlsAttemptCount { get; private set; }
        public string NegotiatedTlsProtocol { get; private set; }
        public string ConnectedRemoteAddress { get; private set; }

        public static KerioTlsConnection Connect(
            string host,
            int port,
            string expectedFingerprint,
            bool acceptAnyCertificate,
            int timeoutMilliseconds)
        {
            return Connect(host, port, expectedFingerprint, acceptAnyCertificate, timeoutMilliseconds, DefaultTlsAttempts);
        }

        public static KerioTlsConnection Connect(
            string host,
            int port,
            string expectedFingerprint,
            bool acceptAnyCertificate,
            int timeoutMilliseconds,
            int maxAttempts)
        {
            if (string.IsNullOrWhiteSpace(host))
                throw new ArgumentException("Server name is required.", "host");
            if (port < 1 || port > 65535)
                throw new ArgumentOutOfRangeException("port");
            if (timeoutMilliseconds < 1000)
                timeoutMilliseconds = 1000;
            if (maxAttempts < 1)
                maxAttempts = 1;
            if (maxAttempts > 10)
                maxAttempts = 10;

            // Kerio VPN DATA in the recovered 9.6.1 protocol is IPv4-oriented in
            // our current implementation. Resolve and connect to an IPv4 address
            // explicitly so TCP/TLS and the later UDP endpoint always refer to the
            // same address family. It also avoids hostname address-family fallback
            // quirks in .NET Framework 4.7.2/SChannel.
            IPAddress[] addresses = ResolveIpv4(host);
            Exception lastError = null;
            string lastEndpoint = host + ":" + port;

            for (int attempt = 1; attempt <= maxAttempts; attempt++)
            {
                IPAddress address = addresses[(attempt - 1) % addresses.Length];
                lastEndpoint = address + ":" + port;
                try
                {
                    KerioTlsConnection connection = ConnectSingle(
                        host,
                        address,
                        port,
                        expectedFingerprint,
                        acceptAnyCertificate,
                        timeoutMilliseconds);
                    connection.TlsAttemptCount = attempt;
                    return connection;
                }
                catch (KerioCertificateRejectedException)
                {
                    // A pin/policy rejection is deterministic and must never be
                    // hidden by retries.
                    throw;
                }
                catch (AuthenticationException ex)
                {
                    lastError = ex;
                }
                catch (IOException ex)
                {
                    lastError = ex;
                }
                catch (SocketException ex)
                {
                    lastError = ex;
                }
                catch (TimeoutException ex)
                {
                    lastError = ex;
                }

                if (attempt < maxAttempts)
                    Thread.Sleep(attempt == 1 ? 350 : (attempt == 2 ? 700 : 1200));
            }

            string detail = lastError == null ? "unknown error" : lastError.Message;
            throw new AuthenticationException(
                string.Format(
                    "Kerio TLS 1.2 handshake failed after {0} automatic attempts. Last endpoint: {1}. Last error: {2}",
                    maxAttempts,
                    lastEndpoint,
                    detail),
                lastError);
        }

        private static KerioTlsConnection ConnectSingle(
            string tlsHostName,
            IPAddress address,
            int port,
            string expectedFingerprint,
            bool acceptAnyCertificate,
            int timeoutMilliseconds)
        {
            TcpClient tcpClient = new TcpClient(AddressFamily.InterNetwork);
            SslStream tls = null;
            bool certificateRejected = false;
            string certificateRejectionReason = null;

            try
            {
                ConnectTcpWithTimeout(tcpClient, new IPEndPoint(address, port), timeoutMilliseconds);
                tcpClient.NoDelay = true;
                tcpClient.ReceiveTimeout = timeoutMilliseconds;
                tcpClient.SendTimeout = timeoutMilliseconds;

                // IMPORTANT (.NET Framework 4.7.2): the certificate instance
                // supplied by SslStream can wrap a certificate context owned by
                // SChannel. Copy the DER bytes while the callback is active.
                byte[] remoteCertificateRawData = null;
                string normalizedExpected = NormalizeFingerprint(expectedFingerprint);

                RemoteCertificateValidationCallback validationCallback = delegate(
                    object sender,
                    X509Certificate certificate,
                    X509Chain chain,
                    SslPolicyErrors sslPolicyErrors)
                {
                    if (certificate == null)
                    {
                        certificateRejected = true;
                        certificateRejectionReason = "Kerio server did not provide a TLS certificate.";
                        return false;
                    }

                    byte[] rawData = certificate.GetRawCertData();
                    remoteCertificateRawData = (byte[])rawData.Clone();

                    if (!string.IsNullOrEmpty(normalizedExpected))
                    {
                        using (X509Certificate2 ownedCertificate = new X509Certificate2(rawData))
                        {
                            string md5 = NormalizeFingerprint(GetCertificateHash(ownedCertificate, "MD5"));
                            string sha256 = NormalizeFingerprint(GetCertificateHash(ownedCertificate, "SHA256"));
                            bool match = string.Equals(normalizedExpected, md5, StringComparison.OrdinalIgnoreCase)
                                || string.Equals(normalizedExpected, sha256, StringComparison.OrdinalIgnoreCase);
                            if (!match)
                            {
                                certificateRejected = true;
                                certificateRejectionReason = "Kerio TLS certificate fingerprint does not match the pinned fingerprint.";
                            }
                            return match;
                        }
                    }

                    if (acceptAnyCertificate)
                        return true;

                    bool accepted = sslPolicyErrors == SslPolicyErrors.None;
                    if (!accepted)
                    {
                        certificateRejected = true;
                        certificateRejectionReason = "Kerio TLS certificate validation failed: " + sslPolicyErrors + ".";
                    }
                    return accepted;
                };

                tls = new SslStream(tcpClient.GetStream(), false, validationCallback);

                // Kerio Control 9.6.1 is stable with TLS 1.2. Using an explicit
                // protocol here avoids intermittent .NET Framework 4.7.2/SChannel
                // SystemDefault negotiation failures that surface as generic SSPI
                // errors on some Windows builds.
                try
                {
                    tls.AuthenticateAsClient(tlsHostName, null, SslProtocols.Tls12, false);
                }
                catch (AuthenticationException ex)
                {
                    if (certificateRejected)
                        throw new KerioCertificateRejectedException(
                            certificateRejectionReason ?? "Kerio TLS certificate was rejected.", ex);
                    throw;
                }

                KerioTlsConnection result = new KerioTlsConnection(tcpClient, tls);
                result.NegotiatedTlsProtocol = tls.SslProtocol.ToString();
                IPEndPoint remote = tcpClient.Client.RemoteEndPoint as IPEndPoint;
                result.ConnectedRemoteAddress = remote == null ? address.ToString() : remote.Address.ToString();
                if (remoteCertificateRawData != null && remoteCertificateRawData.Length > 0)
                    result.RemoteCertificate = new X509Certificate2(remoteCertificateRawData);
                return result;
            }
            catch
            {
                if (tls != null)
                    tls.Dispose();
                tcpClient.Close();
                throw;
            }
        }

        public void Send(byte type, byte[] payload)
        {
            ThrowIfDisposed();
            byte[] bytes = KerioProtocol.Serialize(type, payload);
            _tls.Write(bytes, 0, bytes.Length);
            _tls.Flush();
        }

        public void SendVersion(byte version)
        {
            Send((byte)KerioProtocol.MessageType.Version, new byte[] { version });
        }

        public IPEndPoint GetRemoteEndPoint()
        {
            ThrowIfDisposed();
            IPEndPoint endpoint = _tcpClient.Client.RemoteEndPoint as IPEndPoint;
            if (endpoint == null)
                return null;
            return new IPEndPoint(endpoint.Address, endpoint.Port);
        }

        public void SetReceiveTimeout(int timeoutMilliseconds)
        {
            ThrowIfDisposed();
            // Socket ReceiveTimeout == 0 means infinite. Phase 14 Fix 2 uses
            // one dedicated blocking TLS reader after the initial ROUTES burst
            // so server-side disconnect/ERR frames are observed immediately
            // without short SslStream timeout polling.
            if (timeoutMilliseconds < 0)
                timeoutMilliseconds = 0;
            _tcpClient.ReceiveTimeout = timeoutMilliseconds;
        }

        public void InterruptReceive()
        {
            // Used only during local shutdown to wake the dedicated blocking
            // control reader. Closing/shutting down the transport is safe here
            // because the session is already stopping and Dispose() follows.
            try
            {
                if (_tcpClient != null && _tcpClient.Client != null)
                    _tcpClient.Client.Shutdown(SocketShutdown.Both);
            }
            catch { }
            try
            {
                if (_tcpClient != null)
                    _tcpClient.Close();
            }
            catch { }
        }

        public KerioProtocol.Frame Receive()
        {
            ThrowIfDisposed();

            // Do not discard bytes when the underlying NetworkStream times out.
            // The old implementation used a local header/payload buffer; if a
            // timeout happened after a partial TLS read, the next Receive() call
            // started at a new Kerio header and could desynchronize the stream.
            while (_receiveHeaderCount < KerioProtocol.HeaderLength)
            {
                int read = _tls.Read(
                    _receiveHeader,
                    _receiveHeaderCount,
                    KerioProtocol.HeaderLength - _receiveHeaderCount);
                if (read == 0)
                    throw new EndOfStreamException("Kerio VPN server closed the TLS control connection.");
                _receiveHeaderCount += read;
            }

            if (_receivePayload == null)
            {
                if (_receiveHeader[0] != KerioProtocol.Magic)
                {
                    ResetReceiveState();
                    throw new InvalidDataException(
                        string.Format("Unexpected Kerio frame magic 0x{0:X2}; expected 0x{1:X2}.",
                            _receiveHeader[0], KerioProtocol.Magic));
                }

                int totalLength = _receiveHeader[1] | (_receiveHeader[2] << 8);
                if (totalLength < KerioProtocol.HeaderLength || totalLength > KerioProtocol.MaxObservedFrameLength)
                {
                    ResetReceiveState();
                    throw new InvalidDataException("Invalid Kerio control frame length " + totalLength + ".");
                }

                _receiveFrameType = _receiveHeader[3];
                _receivePayload = new byte[totalLength - KerioProtocol.HeaderLength];
                _receivePayloadCount = 0;
            }

            while (_receivePayloadCount < _receivePayload.Length)
            {
                int read = _tls.Read(
                    _receivePayload,
                    _receivePayloadCount,
                    _receivePayload.Length - _receivePayloadCount);
                if (read == 0)
                    throw new EndOfStreamException("Kerio VPN server closed the TLS control connection.");
                _receivePayloadCount += read;
            }

            byte type = _receiveFrameType;
            byte[] payload = _receivePayload;
            ResetReceiveState(false);
            return new KerioProtocol.Frame(type, payload);
        }

        private void ResetReceiveState()
        {
            ResetReceiveState(true);
        }

        private void ResetReceiveState(bool clearPayload)
        {
            if (clearPayload && _receivePayload != null)
                Array.Clear(_receivePayload, 0, _receivePayload.Length);
            Array.Clear(_receiveHeader, 0, _receiveHeader.Length);
            _receiveHeaderCount = 0;
            _receivePayload = null;
            _receivePayloadCount = 0;
            _receiveFrameType = 0;
        }

        public static CertificateFingerprints GetFingerprints(X509Certificate2 certificate)
        {
            if (certificate == null)
                throw new ArgumentNullException("certificate");

            return new CertificateFingerprints(
                GetCertificateHash(certificate, "MD5"),
                GetCertificateHash(certificate, "SHA256"));
        }

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;
            try
            {
                if (RemoteCertificate != null)
                {
                    RemoteCertificate.Dispose();
                    RemoteCertificate = null;
                }
                _tls.Dispose();
            }
            finally
            {
                _tcpClient.Close();
            }
        }

        private static IPAddress[] ResolveIpv4(string host)
        {
            IPAddress literal;
            if (IPAddress.TryParse(host, out literal))
            {
                if (literal.AddressFamily != AddressFamily.InterNetwork)
                    throw new NotSupportedException("The current Kerio 4090 implementation requires an IPv4 server endpoint.");
                return new IPAddress[] { literal };
            }

            IPAddress[] all = Dns.GetHostAddresses(host);
            List<IPAddress> ipv4 = new List<IPAddress>();
            for (int i = 0; i < all.Length; i++)
            {
                if (all[i].AddressFamily == AddressFamily.InterNetwork)
                    ipv4.Add(all[i]);
            }

            if (ipv4.Count == 0)
                throw new SocketException((int)SocketError.HostNotFound);
            return ipv4.ToArray();
        }

        private static void ConnectTcpWithTimeout(TcpClient client, IPEndPoint endpoint, int timeoutMilliseconds)
        {
            IAsyncResult ar = client.BeginConnect(endpoint.Address, endpoint.Port, null, null);
            try
            {
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMilliseconds, false))
                {
                    client.Close();
                    throw new TimeoutException(
                        string.Format("Timeout connecting to {0}:{1} after {2} ms.", endpoint.Address, endpoint.Port, timeoutMilliseconds));
                }

                client.EndConnect(ar);
            }
            finally
            {
                ar.AsyncWaitHandle.Close();
            }
        }

        private static void ReadExactly(Stream stream, byte[] buffer, int offset, int count)
        {
            int total = 0;
            while (total < count)
            {
                int read = stream.Read(buffer, offset + total, count - total);
                if (read == 0)
                    throw new EndOfStreamException("Kerio VPN server closed the TLS control connection.");
                total += read;
            }
        }

        public static bool IsReadTimeout(IOException exception)
        {
            if (exception == null)
                return false;

            Exception current = exception;
            while (current != null)
            {
                SocketException socketException = current as SocketException;
                if (socketException != null && socketException.SocketErrorCode == SocketError.TimedOut)
                    return true;
                current = current.InnerException;
            }

            string message = exception.Message ?? string.Empty;
            return message.IndexOf("timed out", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   message.IndexOf("timeout", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static string GetCertificateHash(X509Certificate2 certificate, string algorithm)
        {
            byte[] hash;
            if (string.Equals(algorithm, "MD5", StringComparison.OrdinalIgnoreCase))
            {
                using (MD5 md5 = MD5.Create())
                    hash = md5.ComputeHash(certificate.RawData);
            }
            else if (string.Equals(algorithm, "SHA256", StringComparison.OrdinalIgnoreCase))
            {
                using (SHA256 sha256 = SHA256.Create())
                    hash = sha256.ComputeHash(certificate.RawData);
            }
            else
            {
                throw new NotSupportedException("Unsupported certificate hash: " + algorithm);
            }

            return BitConverter.ToString(hash).Replace("-", string.Empty);
        }

        private static string NormalizeFingerprint(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;

            char[] tmp = new char[value.Length];
            int count = 0;
            for (int i = 0; i < value.Length; i++)
            {
                char ch = value[i];
                if (Uri.IsHexDigit(ch))
                    tmp[count++] = char.ToUpperInvariant(ch);
            }

            return new string(tmp, 0, count);
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException("KerioTlsConnection");
        }

        private sealed class KerioCertificateRejectedException : AuthenticationException
        {
            public KerioCertificateRejectedException(string message, Exception innerException)
                : base(message, innerException)
            {
            }
        }
    }

    public sealed class CertificateFingerprints
    {
        public CertificateFingerprints(string md5, string sha256)
        {
            Md5 = md5;
            Sha256 = sha256;
        }

        public string Md5 { get; private set; }
        public string Sha256 { get; private set; }
    }
}
