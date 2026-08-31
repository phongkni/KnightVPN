using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Phase 4 diagnostic:
    /// TLS/auth -> Q_IPCONFIG -> R_IPCONFIG -> initial UDP secret handshake.
    /// It intentionally stops after TLS SECRET_RECEIVED (0x07). No virtual
    /// adapter, route/DNS modification, AES-GCM data packet, or user IP packet
    /// is created in this phase.
    /// </summary>
    public static class KerioPhase4UdpDiscovery
    {
        public static KerioPhase4UdpDiscoveryResult Run(
            string host,
            int port,
            string username,
            string password,
            string fingerprint,
            int connectTimeoutMilliseconds,
            int configFrameTimeoutMilliseconds,
            int maxConfigFrames,
            int udpMaxAttempts)
        {
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentException("Username is required.", "username");
            if (password == null)
                throw new ArgumentNullException("password");
            if (string.IsNullOrWhiteSpace(fingerprint))
                throw new ArgumentException("Certificate fingerprint is required for Phase 4.", "fingerprint");
            if (configFrameTimeoutMilliseconds < 500)
                configFrameTimeoutMilliseconds = 500;
            if (maxConfigFrames < 1) maxConfigFrames = 1;
            if (maxConfigFrames > 16) maxConfigFrames = 16;
            if (udpMaxAttempts < 1) udpMaxAttempts = 1;
            if (udpMaxAttempts > 10) udpMaxAttempts = 10;

            KerioPhase4UdpDiscoveryResult result = new KerioPhase4UdpDiscoveryResult();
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
                FillCertificate(result, connection.RemoteCertificate);

                // VERSION
                connection.SendVersion(KerioProtocol.ClientProtocolVersion);
                KerioProtocol.Frame versionResponse = connection.Receive();
                result.VersionResponseType = versionResponse.Type;
                result.VersionResponsePayloadHex = KerioProtocol.ToHex(versionResponse.Payload);

                if (versionResponse.Type != (byte)KerioProtocol.MessageType.Version ||
                    versionResponse.Payload == null ||
                    versionResponse.Payload.Length != 1)
                {
                    result.Status = KerioPhase4UdpDiscoveryStatus.UnexpectedResponse;
                    result.Message = string.Format(
                        "Unexpected VERSION response: type=0x{0:X2}, payload={1}.",
                        versionResponse.Type,
                        result.VersionResponsePayloadHex);
                    return result;
                }

                result.ServerProtocolVersion = versionResponse.Payload[0];
                if (result.ServerProtocolVersion.Value != KerioProtocol.ClientProtocolVersion)
                {
                    result.Status = KerioPhase4UdpDiscoveryStatus.ProtocolVersionMismatch;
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
                        ? KerioPhase4UdpDiscoveryStatus.AuthenticationFailed
                        : KerioPhase4UdpDiscoveryStatus.UnexpectedResponse;
                    result.Message = string.Format(
                        "USERNAME stage failed: type=0x{0:X2}, payload={1}.",
                        usernameResponse.Type,
                        result.UsernameResponsePayloadHex);
                    return result;
                }

                // PASSWORD. Never retained in a result/log.
                connection.Send(
                    (byte)KerioProtocol.MessageType.Password,
                    KerioProtocol.EncodeNullTerminatedUtf8(password));
                KerioProtocol.Frame passwordResponse = connection.Receive();
                result.PasswordResponseType = passwordResponse.Type;
                result.PasswordResponsePayloadHex = KerioProtocol.ToHex(passwordResponse.Payload);
                if (passwordResponse.Type != (byte)KerioProtocol.MessageType.Ok)
                {
                    result.Status = passwordResponse.Type == (byte)KerioProtocol.MessageType.Error
                        ? KerioPhase4UdpDiscoveryStatus.AuthenticationFailed
                        : KerioPhase4UdpDiscoveryStatus.UnexpectedResponse;
                    result.Message = string.Format(
                        "PASSWORD stage failed: type=0x{0:X2}, payload={1}.",
                        passwordResponse.Type,
                        result.PasswordResponsePayloadHex);
                    return result;
                }
                result.AuthenticationSucceeded = true;

                // Keep this object alive throughout the UDP discovery so the
                // negotiated client AES key is not destroyed before the end of
                // the same session. Phase 4 does not use it for data packets yet.
                using (KerioIpConfigRequest request = KerioIpConfigRequest.CreateProtocolV4())
                {
                    result.QueryIpConfigPayloadLength = KerioIpConfigRequest.PayloadLength;
                    result.QueryIpConfigSafeDescription = request.GetSafeHeaderDescription();
                    connection.Send(
                        (byte)KerioProtocol.MessageType.QueryIpConfig,
                        request.GetPayloadForSend());
                    result.QueryIpConfigSent = true;

                    connection.SetReceiveTimeout(configFrameTimeoutMilliseconds);
                    for (int i = 0; i < maxConfigFrames && result.IpConfig == null; i++)
                    {
                        KerioProtocol.Frame frame;
                        try
                        {
                            frame = connection.Receive();
                        }
                        catch (EndOfStreamException)
                        {
                            result.ControlConnectionClosed = true;
                            result.Status = KerioPhase4UdpDiscoveryStatus.ConfigNotReceived;
                            result.Message = "Server closed the TLS control connection before R_IPCONFIG.";
                            return result;
                        }
                        catch (IOException ex)
                        {
                            if (KerioTlsConnection.IsReadTimeout(ex))
                            {
                                result.ConfigReadTimedOut = true;
                                result.Status = KerioPhase4UdpDiscoveryStatus.ConfigNotReceived;
                                result.Message = "Timed out waiting for R_IPCONFIG after Q_IPCONFIG.";
                                return result;
                            }
                            throw;
                        }

                        result.ControlFrames.Add(KerioCapturedFrame.Create(frame));
                        if (frame.Type == (byte)KerioProtocol.MessageType.Error)
                        {
                            result.Status = KerioPhase4UdpDiscoveryStatus.ConfigRejected;
                            result.Message = "Kerio server rejected Q_IPCONFIG with ERR (0x04).";
                            return result;
                        }
                        if (frame.Type == (byte)KerioProtocol.MessageType.ReplyIpConfig)
                        {
                            result.IpConfig = KerioIpConfig.TryParse(frame.Payload, result.ServerProtocolVersion.Value);
                            break;
                        }
                        if (frame.Type == (byte)KerioProtocol.MessageType.Routes)
                            result.Routes = KerioRoutes.TryParse(frame.Payload);
                    }

                    if (result.IpConfig == null || !result.IpConfig.IsValid)
                    {
                        result.Status = KerioPhase4UdpDiscoveryStatus.ConfigNotReceived;
                        result.Message = result.IpConfig == null
                            ? "R_IPCONFIG was not received."
                            : "R_IPCONFIG was received but could not be decoded: " + result.IpConfig.Error;
                        return result;
                    }

                    result.UdpSecretSha256 = result.IpConfig.UdpSecretSha256;
                    byte[] udpSecret = result.IpConfig.GetUdpSecretCopy();
                    if (udpSecret == null || udpSecret.Length != KerioUdpSecretHandshake.SecretLength)
                    {
                        if (udpSecret != null)
                            Array.Clear(udpSecret, 0, udpSecret.Length);
                        result.IpConfig.ClearSensitiveMaterial();
                        result.Status = KerioPhase4UdpDiscoveryStatus.UdpSecretMissing;
                        result.Message = "R_IPCONFIG did not contain the expected 128-byte UDP session secret.";
                        return result;
                    }

                    try
                    {
                        IPEndPoint remote = connection.GetRemoteEndPoint();
                        if (remote == null)
                        {
                            result.Status = KerioPhase4UdpDiscoveryStatus.UdpEndpointUnavailable;
                            result.Message = "Could not determine the TCP peer endpoint for the UDP handshake.";
                            return result;
                        }
                        if (remote.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                        {
                            result.Status = KerioPhase4UdpDiscoveryStatus.UdpEndpointUnavailable;
                            result.Message = "Phase 4 currently requires an IPv4 Kerio server endpoint.";
                            return result;
                        }

                        result.UdpHandshake = KerioUdpSecretHandshake.Run(
                            connection,
                            remote,
                            udpSecret,
                            udpMaxAttempts,
                            KerioUdpSecretHandshake.OfficialRetryIntervalMilliseconds);

                        // Append only safe control-frame metadata. SECRET_RECEIVED
                        // does not expose the 128-byte UDP secret.
                        for (int i = 0; i < result.UdpHandshake.ControlFrames.Count; i++)
                            result.ControlFrames.Add(result.UdpHandshake.ControlFrames[i]);

                        if (result.UdpHandshake.SecretReceived)
                        {
                            result.Status = KerioPhase4UdpDiscoveryStatus.Success;
                            result.Message = "UDP :4090 secret handshake confirmed by TLS SECRET_RECEIVED (0x07).";
                        }
                        else if (result.UdpHandshake.ServerRejected)
                        {
                            result.Status = KerioPhase4UdpDiscoveryStatus.UdpRejected;
                            result.Message = "Kerio server rejected the UDP secret handshake with ERR (0x04).";
                        }
                        else if (result.UdpHandshake.ControlConnectionClosed)
                        {
                            result.Status = KerioPhase4UdpDiscoveryStatus.UdpNotConfirmed;
                            result.Message = "TLS control connection closed before SECRET_RECEIVED.";
                        }
                        else
                        {
                            result.Status = KerioPhase4UdpDiscoveryStatus.UdpNotConfirmed;
                            result.Message = "UDP secret datagrams were sent, but SECRET_RECEIVED was not observed.";
                        }
                    }
                    finally
                    {
                        Array.Clear(udpSecret, 0, udpSecret.Length);
                        result.IpConfig.ClearSensitiveMaterial();
                    }
                }
            }

            return result;
        }

        private static void FillCertificate(KerioPhase4UdpDiscoveryResult result, X509Certificate2 certificate)
        {
            CertificateFingerprints fingerprints = certificate == null
                ? new CertificateFingerprints(string.Empty, string.Empty)
                : KerioTlsConnection.GetFingerprints(certificate);
            result.CertificateSubject = certificate == null ? string.Empty : certificate.Subject;
            result.CertificateMd5 = fingerprints.Md5;
            result.CertificateSha256 = fingerprints.Sha256;
        }
    }

    public enum KerioPhase4UdpDiscoveryStatus
    {
        Unknown = 0,
        Success = 1,
        AuthenticationFailed = 2,
        UnexpectedResponse = 3,
        ProtocolVersionMismatch = 4,
        ConfigRejected = 5,
        ConfigNotReceived = 6,
        UdpSecretMissing = 7,
        UdpEndpointUnavailable = 8,
        UdpRejected = 9,
        UdpNotConfirmed = 10
    }

    public sealed class KerioPhase4UdpDiscoveryResult
    {
        public KerioPhase4UdpDiscoveryResult()
        {
            ControlFrames = new List<KerioCapturedFrame>();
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
        public bool ConfigReadTimedOut { get; set; }
        public bool ControlConnectionClosed { get; set; }
        public List<KerioCapturedFrame> ControlFrames { get; private set; }
        public KerioIpConfig IpConfig { get; set; }
        public KerioRoutes Routes { get; set; }
        public string UdpSecretSha256 { get; set; }
        public KerioUdpSecretHandshakeResult UdpHandshake { get; set; }
        public KerioPhase4UdpDiscoveryStatus Status { get; set; }
        public string Message { get; set; }

        public bool IsSuccess
        {
            get { return Status == KerioPhase4UdpDiscoveryStatus.Success; }
        }
    }
}
