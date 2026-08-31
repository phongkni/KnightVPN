using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Phase 3 diagnostic: authenticate to Kerio :4090, send the protocol-v4
    /// Q_IPCONFIG request (type 0x05), and inspect R_IPCONFIG/ROUTES. It does
    /// not create an adapter, modify routes/DNS, or start the UDP data tunnel.
    /// </summary>
    public static class KerioPhase3ConfigDiscovery
    {
        public static KerioPhase3ConfigDiscoveryResult Run(
            string host,
            int port,
            string username,
            string password,
            string fingerprint,
            int connectTimeoutMilliseconds,
            int frameTimeoutMilliseconds,
            int maxFrames)
        {
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentException("Username is required.", "username");
            if (password == null)
                throw new ArgumentNullException("password");
            if (string.IsNullOrWhiteSpace(fingerprint))
                throw new ArgumentException("Certificate fingerprint is required for Phase 3.", "fingerprint");
            if (frameTimeoutMilliseconds < 500)
                frameTimeoutMilliseconds = 500;
            if (maxFrames < 1)
                maxFrames = 1;
            if (maxFrames > 32)
                maxFrames = 32;

            KerioPhase3ConfigDiscoveryResult result = new KerioPhase3ConfigDiscoveryResult();
            result.Host = host;
            result.Port = port;
            result.Username = username;

            using (KerioTlsConnection connection = KerioTlsConnection.Connect(
                host,
                port,
                fingerprint,
                false,
                connectTimeoutMilliseconds))
            {
                X509Certificate2 certificate = connection.RemoteCertificate;
                CertificateFingerprints fingerprints = certificate == null
                    ? new CertificateFingerprints(string.Empty, string.Empty)
                    : KerioTlsConnection.GetFingerprints(certificate);

                result.CertificateSubject = certificate == null ? string.Empty : certificate.Subject;
                result.CertificateMd5 = fingerprints.Md5;
                result.CertificateSha256 = fingerprints.Sha256;

                // VERSION
                connection.SendVersion(KerioProtocol.ClientProtocolVersion);
                KerioProtocol.Frame versionResponse = connection.Receive();
                result.VersionResponseType = versionResponse.Type;
                result.VersionResponsePayloadHex = KerioProtocol.ToHex(versionResponse.Payload);

                if (versionResponse.Type != (byte)KerioProtocol.MessageType.Version ||
                    versionResponse.Payload == null ||
                    versionResponse.Payload.Length != 1)
                {
                    result.Status = KerioPhase3ConfigDiscoveryStatus.UnexpectedResponse;
                    result.Message = string.Format(
                        "Unexpected VERSION response: type=0x{0:X2}, payload={1}.",
                        versionResponse.Type,
                        result.VersionResponsePayloadHex);
                    return result;
                }

                result.ServerProtocolVersion = versionResponse.Payload[0];
                if (result.ServerProtocolVersion.Value != KerioProtocol.ClientProtocolVersion)
                {
                    result.Status = KerioPhase3ConfigDiscoveryStatus.ProtocolVersionMismatch;
                    result.Message = string.Format(
                        "Server protocol version is {0}; this diagnostic expects version {1}.",
                        result.ServerProtocolVersion.Value,
                        KerioProtocol.ClientProtocolVersion);
                    return result;
                }

                // USERNAME
                connection.Send(
                    (byte)KerioProtocol.MessageType.Username,
                    KerioProtocol.EncodeNullTerminatedUtf8(username));
                KerioProtocol.Frame usernameResponse = connection.Receive();
                result.UsernameResponseType = usernameResponse.Type;
                result.UsernameResponsePayloadHex = KerioProtocol.ToHex(usernameResponse.Payload);

                if (usernameResponse.Type != (byte)KerioProtocol.MessageType.Ok)
                {
                    result.Status = usernameResponse.Type == (byte)KerioProtocol.MessageType.Error
                        ? KerioPhase3ConfigDiscoveryStatus.AuthenticationFailed
                        : KerioPhase3ConfigDiscoveryStatus.UnexpectedResponse;
                    result.Message = string.Format(
                        "USERNAME stage failed: type=0x{0:X2}, payload={1}.",
                        usernameResponse.Type,
                        result.UsernameResponsePayloadHex);
                    return result;
                }

                // PASSWORD - never copied into result/log.
                connection.Send(
                    (byte)KerioProtocol.MessageType.Password,
                    KerioProtocol.EncodeNullTerminatedUtf8(password));
                KerioProtocol.Frame passwordResponse = connection.Receive();
                result.PasswordResponseType = passwordResponse.Type;
                result.PasswordResponsePayloadHex = KerioProtocol.ToHex(passwordResponse.Payload);

                if (passwordResponse.Type != (byte)KerioProtocol.MessageType.Ok)
                {
                    result.Status = passwordResponse.Type == (byte)KerioProtocol.MessageType.Error
                        ? KerioPhase3ConfigDiscoveryStatus.AuthenticationFailed
                        : KerioPhase3ConfigDiscoveryStatus.UnexpectedResponse;
                    result.Message = string.Format(
                        "PASSWORD stage failed: type=0x{0:X2}, payload={1}.",
                        passwordResponse.Type,
                        result.PasswordResponsePayloadHex);
                    return result;
                }

                result.AuthenticationSucceeded = true;

                // The official 9.6.1 protocol-v4 flow does not wait passively
                // here. It generates an initial AES-GCM context and sends
                // Q_IPCONFIG (0x05). Q_KEYCHANGE (0x08) is a later re-key step.
                using (KerioIpConfigRequest request = KerioIpConfigRequest.CreateProtocolV4())
                {
                    result.QueryIpConfigPayloadLength = KerioIpConfigRequest.PayloadLength;
                    result.QueryIpConfigSafeDescription = request.GetSafeHeaderDescription();
                    connection.Send(
                        (byte)KerioProtocol.MessageType.QueryIpConfig,
                        request.GetPayloadForSend());
                    result.QueryIpConfigSent = true;
                }

                connection.SetReceiveTimeout(frameTimeoutMilliseconds);

                for (int i = 0; i < maxFrames; i++)
                {
                    KerioProtocol.Frame frame;
                    try
                    {
                        frame = connection.Receive();
                    }
                    catch (EndOfStreamException)
                    {
                        result.ConnectionClosedByServer = true;
                        break;
                    }
                    catch (IOException ex)
                    {
                        if (KerioTlsConnection.IsReadTimeout(ex))
                        {
                            result.CaptureTimedOut = true;
                            break;
                        }
                        throw;
                    }

                    KerioCapturedFrame captured = KerioCapturedFrame.Create(frame);
                    result.Frames.Add(captured);

                    if (frame.Type == (byte)KerioProtocol.MessageType.Error)
                    {
                        result.QueryIpConfigRejected = true;
                        break;
                    }
                    else if (frame.Type == (byte)KerioProtocol.MessageType.ReplyIpConfig)
                    {
                        result.IpConfig = KerioIpConfig.TryParse(frame.Payload, result.ServerProtocolVersion.Value);
                    }
                    else if (frame.Type == (byte)KerioProtocol.MessageType.Routes)
                    {
                        result.Routes = KerioRoutes.TryParse(frame.Payload);
                    }
                    else if (frame.Type == (byte)KerioProtocol.MessageType.ReplyKeyChange)
                    {
                        result.SawReplyKeyChange = true;
                    }
                    else if (frame.Type == (byte)KerioProtocol.MessageType.ReplyKeepAlive)
                    {
                        result.SawReplyKeepAlive = true;
                    }
                }

                result.Status = KerioPhase3ConfigDiscoveryStatus.Success;
                if (result.QueryIpConfigRejected)
                    result.Message = "Authentication succeeded, but the server rejected Q_IPCONFIG with ERR (0x04).";
                else if (result.IpConfig != null && result.IpConfig.IsValid)
                    result.Message = "Q_IPCONFIG accepted and protocol-v4 R_IPCONFIG was decoded.";
                else if (result.Frames.Count == 0)
                    result.Message = "Q_IPCONFIG was sent, but no control frame arrived before the capture timeout.";
                else
                    result.Message = "Q_IPCONFIG was sent and control frame(s) were captured; R_IPCONFIG was not decoded yet.";

                // Phase 3 only reports a hash of the 128-byte UDP secret. Do
                // not retain the secret after the diagnostic session ends.
                if (result.IpConfig != null)
                    result.IpConfig.ClearSensitiveMaterial();
                return result;
            }
        }
    }

    public enum KerioPhase3ConfigDiscoveryStatus
    {
        Unknown = 0,
        Success = 1,
        AuthenticationFailed = 2,
        UnexpectedResponse = 3,
        ProtocolVersionMismatch = 4
    }

    public sealed class KerioPhase3ConfigDiscoveryResult
    {
        public KerioPhase3ConfigDiscoveryResult()
        {
            Frames = new List<KerioCapturedFrame>();
        }

        public string Host { get; set; }
        public int Port { get; set; }
        public string Username { get; set; }
        public string CertificateSubject { get; set; }
        public string CertificateMd5 { get; set; }
        public string CertificateSha256 { get; set; }
        public byte VersionResponseType { get; set; }
        public string VersionResponsePayloadHex { get; set; }
        public int? ServerProtocolVersion { get; set; }
        public byte UsernameResponseType { get; set; }
        public string UsernameResponsePayloadHex { get; set; }
        public byte PasswordResponseType { get; set; }
        public string PasswordResponsePayloadHex { get; set; }
        public bool AuthenticationSucceeded { get; set; }
        public bool QueryIpConfigSent { get; set; }
        public int QueryIpConfigPayloadLength { get; set; }
        public string QueryIpConfigSafeDescription { get; set; }
        public bool QueryIpConfigRejected { get; set; }
        public bool CaptureTimedOut { get; set; }
        public bool ConnectionClosedByServer { get; set; }
        public bool SawReplyKeyChange { get; set; }
        public bool SawReplyKeepAlive { get; set; }
        public List<KerioCapturedFrame> Frames { get; private set; }
        public KerioIpConfig IpConfig { get; set; }
        public KerioRoutes Routes { get; set; }
        public KerioPhase3ConfigDiscoveryStatus Status { get; set; }
        public string Message { get; set; }

        public bool IsSuccess
        {
            get { return Status == KerioPhase3ConfigDiscoveryStatus.Success; }
        }
    }

    public sealed class KerioCapturedFrame
    {
        public byte Type { get; private set; }
        public string Name { get; private set; }
        public int PayloadLength { get; private set; }
        public string PayloadSha256 { get; private set; }
        public string PreviewHex { get; private set; }
        public bool PreviewSuppressed { get; private set; }

        public static KerioCapturedFrame Create(KerioProtocol.Frame frame)
        {
            byte[] payload = frame.Payload ?? new byte[0];
            bool sensitive = frame.Type == (byte)KerioProtocol.MessageType.QueryKeyChange ||
                             frame.Type == (byte)KerioProtocol.MessageType.ReplyKeyChange;

            KerioCapturedFrame result = new KerioCapturedFrame();
            result.Type = frame.Type;
            result.Name = KerioProtocol.GetMessageTypeName(frame.Type);
            result.PayloadLength = payload.Length;
            result.PayloadSha256 = ComputeSha256(payload);
            result.PreviewSuppressed = sensitive;
            result.PreviewHex = sensitive
                ? "<suppressed for key-change frame>"
                : KerioProtocol.ToHexPreview(payload, 64);
            return result;
        }

        private static string ComputeSha256(byte[] bytes)
        {
            using (SHA256 sha256 = SHA256.Create())
                return BitConverter.ToString(sha256.ComputeHash(bytes ?? new byte[0])).Replace("-", string.Empty);
        }
    }

    public sealed class KerioIpConfig : IDisposable
    {
        private byte[] _udpSecret;
        public bool IsValid { get; private set; }
        public string Layout { get; private set; }
        public int PayloadLength { get; private set; }
        public string IpAddress { get; private set; }
        public string SubnetMask { get; private set; }
        public int? CepSeconds { get; private set; }
        public string Dns1 { get; private set; }
        public string Dns2 { get; private set; }
        public string DnsSuffix { get; private set; }
        public string Wins1 { get; private set; }
        public string Wins2 { get; private set; }
        public byte? Flags { get; private set; }
        public string UnknownTailSha256 { get; private set; }
        public string UdpSecretSha256 { get; private set; }
        public bool HasUdpSecret { get { return _udpSecret != null && _udpSecret.Length == 0x80; } }
        public string Error { get; private set; }

        public static KerioIpConfig TryParse(byte[] payload, int protocolVersion)
        {
            KerioIpConfig result = new KerioIpConfig();
            payload = payload ?? new byte[0];
            result.PayloadLength = payload.Length;

            // Kerio 9.6.1 client behavior observed from the Linux client:
            // protocol >= 4 -> 0x19B-byte R_IPCONFIG V3 layout.
            if (protocolVersion >= 4)
            {
                result.Layout = "R_IPCONFIG V3 / protocol v4 layout";
                if (payload.Length != 0x19B)
                {
                    result.Error = string.Format("Expected 411 bytes (0x19B), received {0}.", payload.Length);
                    return result;
                }

                result.IpAddress = ReadIpv4(payload, 0x00);
                result.SubnetMask = ReadIpv4(payload, 0x04);
                result.CepSeconds = ReadUInt16NetworkOrder(payload, 0x08);
                result.Dns1 = ReadIpv4(payload, 0x0A);
                result.Dns2 = ReadIpv4(payload, 0x0E);
                result.DnsSuffix = ReadNullTerminatedUtf8(payload, 0x12, 0x100);
                result.Wins1 = ReadIpv4(payload, 0x112);
                result.Wins2 = ReadIpv4(payload, 0x116);
                result.Flags = payload[0x11A];
                result.UnknownTailSha256 = ComputeSha256(payload, 0x11B, 0x80);
                result.UdpSecretSha256 = result.UnknownTailSha256;
                result._udpSecret = new byte[0x80];
                Buffer.BlockCopy(payload, 0x11B, result._udpSecret, 0, result._udpSecret.Length);
                result.IsValid = true;
                return result;
            }

            result.Layout = "Older R_IPCONFIG layout";
            result.Error = "Phase 3 parser currently decodes the protocol-v4 layout only.";
            return result;
        }

        public byte[] GetUdpSecretCopy()
        {
            if (!HasUdpSecret)
                return null;
            return (byte[])_udpSecret.Clone();
        }

        public void ClearSensitiveMaterial()
        {
            if (_udpSecret != null)
            {
                Array.Clear(_udpSecret, 0, _udpSecret.Length);
                _udpSecret = null;
            }
        }

        public void Dispose()
        {
            ClearSensitiveMaterial();
        }

        private static string ReadIpv4(byte[] payload, int offset)
        {
            byte[] address = new byte[4];
            Buffer.BlockCopy(payload, offset, address, 0, 4);
            return new IPAddress(address).ToString();
        }

        private static int ReadUInt16NetworkOrder(byte[] payload, int offset)
        {
            return (payload[offset] << 8) | payload[offset + 1];
        }

        private static string ReadNullTerminatedUtf8(byte[] payload, int offset, int maxLength)
        {
            int length = 0;
            while (length < maxLength && payload[offset + length] != 0)
                length++;
            return length == 0 ? string.Empty : Encoding.UTF8.GetString(payload, offset, length);
        }

        private static string ComputeSha256(byte[] payload, int offset, int count)
        {
            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] hash = sha256.ComputeHash(payload, offset, count);
                return BitConverter.ToString(hash).Replace("-", string.Empty);
            }
        }
    }

    public sealed class KerioRouteEntry
    {
        public string Network { get; set; }
        public string Mask { get; set; }

        public override string ToString()
        {
            return Network + " / " + Mask;
        }
    }

    public sealed class KerioRoutes
    {
        public KerioRoutes()
        {
            Entries = new List<KerioRouteEntry>();
        }

        public bool IsValid { get; private set; }
        public byte Flags { get; private set; }
        public int DeclaredCount { get; private set; }
        public int PayloadLength { get; private set; }
        public int ExpectedLength { get; private set; }
        public string Error { get; private set; }
        public List<KerioRouteEntry> Entries { get; private set; }

        public static KerioRoutes TryParse(byte[] payload)
        {
            KerioRoutes result = new KerioRoutes();
            payload = payload ?? new byte[0];
            result.PayloadLength = payload.Length;

            if (payload.Length < 2)
            {
                result.Error = "ROUTES payload is shorter than 2 bytes.";
                return result;
            }

            result.Flags = payload[0];
            result.DeclaredCount = payload[1];
            result.ExpectedLength = 2 + (result.DeclaredCount * 8);

            if (payload.Length != result.ExpectedLength)
            {
                result.Error = string.Format(
                    "ROUTES length mismatch: declared {0} route(s) -> {1} bytes, received {2}.",
                    result.DeclaredCount,
                    result.ExpectedLength,
                    payload.Length);
                return result;
            }

            for (int i = 0; i < result.DeclaredCount; i++)
            {
                int offset = 2 + (i * 8);
                result.Entries.Add(new KerioRouteEntry
                {
                    Network = ReadIpv4(payload, offset),
                    Mask = ReadIpv4(payload, offset + 4)
                });
            }

            result.IsValid = true;
            return result;
        }

        private static string ReadIpv4(byte[] payload, int offset)
        {
            byte[] address = new byte[4];
            Buffer.BlockCopy(payload, offset, address, 0, 4);
            return new IPAddress(address).ToString();
        }
    }
}
