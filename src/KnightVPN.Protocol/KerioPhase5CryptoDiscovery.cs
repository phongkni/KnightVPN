using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Phase 5 diagnostic:
    /// - validates the Windows CNG AES-128-GCM implementation with a NIST vector
    /// - performs the already-confirmed TLS/auth/Q_IPCONFIG/R_IPCONFIG flow
    /// - keeps one UDP socket alive through secret registration
    /// - sends only the official unencrypted UDP keepalive
    /// - passively captures UDP DATA and attempts AES-GCM decryption
    ///
    /// It never creates a virtual adapter, modifies routes/DNS, or injects an
    /// encrypted user/IP packet into the Kerio tunnel.
    /// </summary>
    public static class KerioPhase5CryptoDiscovery
    {
        public static KerioPhase5CryptoDiscoveryResult Run(
            string host,
            int port,
            string username,
            string password,
            string fingerprint,
            int connectTimeoutMilliseconds,
            int configFrameTimeoutMilliseconds,
            int maxConfigFrames,
            int udpMaxAttempts,
            int passiveCaptureMilliseconds)
        {
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentException("Username is required.", "username");
            if (password == null)
                throw new ArgumentNullException("password");
            if (string.IsNullOrWhiteSpace(fingerprint))
                throw new ArgumentException("Certificate fingerprint is required for Phase 5.", "fingerprint");
            if (configFrameTimeoutMilliseconds < 500)
                configFrameTimeoutMilliseconds = 500;
            if (maxConfigFrames < 1) maxConfigFrames = 1;
            if (maxConfigFrames > 16) maxConfigFrames = 16;
            if (udpMaxAttempts < 1) udpMaxAttempts = 1;
            if (udpMaxAttempts > 10) udpMaxAttempts = 10;
            if (passiveCaptureMilliseconds < 1000) passiveCaptureMilliseconds = 1000;
            if (passiveCaptureMilliseconds > 30000) passiveCaptureMilliseconds = 30000;

            KerioPhase5CryptoDiscoveryResult result = new KerioPhase5CryptoDiscoveryResult();
            result.Host = host;
            result.Port = port;
            result.Username = username;
            result.PassiveCaptureMilliseconds = passiveCaptureMilliseconds;

            // Do this before sending credentials. If the local AES-GCM wrapper
            // is not trustworthy, Phase 5 stops immediately.
            result.CryptoSelfTest = KerioAesGcmCng.RunSelfTest();
            if (result.CryptoSelfTest == null || !result.CryptoSelfTest.Passed)
            {
                result.Status = KerioPhase5CryptoDiscoveryStatus.CryptoSelfTestFailed;
                result.Message = "Windows CNG AES-GCM self-test failed; network authentication was not attempted.";
                return result;
            }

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
                    result.Status = KerioPhase5CryptoDiscoveryStatus.UnexpectedResponse;
                    result.Message = string.Format(
                        "Unexpected VERSION response: type=0x{0:X2}, payload={1}.",
                        versionResponse.Type,
                        result.VersionResponsePayloadHex);
                    return result;
                }

                result.ServerProtocolVersion = versionResponse.Payload[0];
                if (result.ServerProtocolVersion.Value != KerioProtocol.ClientProtocolVersion)
                {
                    result.Status = KerioPhase5CryptoDiscoveryStatus.ProtocolVersionMismatch;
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
                        ? KerioPhase5CryptoDiscoveryStatus.AuthenticationFailed
                        : KerioPhase5CryptoDiscoveryStatus.UnexpectedResponse;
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
                        ? KerioPhase5CryptoDiscoveryStatus.AuthenticationFailed
                        : KerioPhase5CryptoDiscoveryStatus.UnexpectedResponse;
                    result.Message = string.Format(
                        "PASSWORD stage failed: type=0x{0:X2}, payload={1}.",
                        passwordResponse.Type,
                        result.PasswordResponsePayloadHex);
                    return result;
                }
                result.AuthenticationSucceeded = true;

                using (KerioIpConfigRequest request = KerioIpConfigRequest.CreateProtocolV4())
                {
                    byte[] aesKey = null;
                    byte[] udpSecret = null;
                    try
                    {
                        aesKey = request.GetAesKeyCopy();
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
                                result.Status = KerioPhase5CryptoDiscoveryStatus.ConfigNotReceived;
                                result.Message = "Server closed the TLS control connection before R_IPCONFIG.";
                                return result;
                            }
                            catch (IOException ex)
                            {
                                if (KerioTlsConnection.IsReadTimeout(ex))
                                {
                                    result.ConfigReadTimedOut = true;
                                    result.Status = KerioPhase5CryptoDiscoveryStatus.ConfigNotReceived;
                                    result.Message = "Timed out waiting for R_IPCONFIG after Q_IPCONFIG.";
                                    return result;
                                }
                                throw;
                            }

                            result.ControlFrames.Add(KerioCapturedFrame.Create(frame));
                            if (frame.Type == (byte)KerioProtocol.MessageType.Error)
                            {
                                result.Status = KerioPhase5CryptoDiscoveryStatus.ConfigRejected;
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
                            result.Status = KerioPhase5CryptoDiscoveryStatus.ConfigNotReceived;
                            result.Message = result.IpConfig == null
                                ? "R_IPCONFIG was not received."
                                : "R_IPCONFIG was received but could not be decoded: " + result.IpConfig.Error;
                            return result;
                        }

                        result.UdpSecretSha256 = result.IpConfig.UdpSecretSha256;
                        udpSecret = result.IpConfig.GetUdpSecretCopy();
                        result.IpConfig.ClearSensitiveMaterial();

                        if (udpSecret == null || udpSecret.Length != KerioUdpSecretHandshake.SecretLength)
                        {
                            result.Status = KerioPhase5CryptoDiscoveryStatus.UdpSecretMissing;
                            result.Message = "R_IPCONFIG did not contain the expected 128-byte UDP session secret.";
                            return result;
                        }

                        IPEndPoint remote = connection.GetRemoteEndPoint();
                        if (remote == null || remote.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                        {
                            result.Status = KerioPhase5CryptoDiscoveryStatus.UdpEndpointUnavailable;
                            result.Message = "Could not determine a usable IPv4 Kerio endpoint for UDP :4090.";
                            return result;
                        }

                        using (KerioUdpSession udp = KerioUdpSession.Open(remote))
                        {
                            result.UdpRemoteAddress = remote.Address.ToString();
                            result.UdpRemotePort = remote.Port;
                            result.UdpLocalPort = udp.LocalPort;

                            result.UdpRegistration = RegisterUdpSecret(
                                connection,
                                udp,
                                udpSecret,
                                udpMaxAttempts,
                                KerioUdpSecretHandshake.OfficialRetryIntervalMilliseconds);

                            for (int i = 0; i < result.UdpRegistration.ControlFrames.Count; i++)
                                result.ControlFrames.Add(result.UdpRegistration.ControlFrames[i]);

                            if (!result.UdpRegistration.SecretReceived)
                            {
                                result.Status = result.UdpRegistration.ServerRejected
                                    ? KerioPhase5CryptoDiscoveryStatus.UdpRejected
                                    : KerioPhase5CryptoDiscoveryStatus.UdpNotConfirmed;
                                result.Message = result.UdpRegistration.ServerRejected
                                    ? "Kerio server rejected the UDP secret registration."
                                    : "UDP secret registration was not confirmed by TLS SECRET_RECEIVED.";
                                return result;
                            }

                            byte[] keepAlive = KerioUdpDataProtocol.BuildKeepAliveDatagram();
                            try
                            {
                                result.UdpKeepAliveBytesSent = udp.Send(keepAlive);
                                result.UdpKeepAliveSent = result.UdpKeepAliveBytesSent == keepAlive.Length;
                                result.UdpKeepAliveHex = KerioProtocol.ToHex(keepAlive).ToUpperInvariant();
                            }
                            finally
                            {
                                Array.Clear(keepAlive, 0, keepAlive.Length);
                            }

                            if (!result.UdpKeepAliveSent)
                            {
                                result.Status = KerioPhase5CryptoDiscoveryStatus.UdpKeepAliveFailed;
                                result.Message = "The UDP keepalive datagram was not sent in full.";
                                return result;
                            }

                            CaptureUdpData(udp, aesKey, passiveCaptureMilliseconds, result);
                        }

                        if (result.DataDatagramsObserved > 0)
                        {
                            if (result.DataDecryptSuccessCount > 0)
                            {
                                result.Status = KerioPhase5CryptoDiscoveryStatus.SuccessDecryptedData;
                                result.Message = "AES-GCM DATA decryption was validated on passively received Kerio UDP traffic.";
                            }
                            else
                            {
                                result.Status = KerioPhase5CryptoDiscoveryStatus.DataDecryptFailed;
                                result.Message = "Encrypted Kerio DATA was observed, but none authenticated with the negotiated AES key. The direction/key or frame assumptions need more analysis.";
                            }
                        }
                        else
                        {
                            result.Status = KerioPhase5CryptoDiscoveryStatus.SuccessNoData;
                            result.Message = "CNG AES-GCM, UDP registration, and Kerio UDP keepalive succeeded; no encrypted DATA arrived during the passive capture window.";
                        }
                    }
                    finally
                    {
                        if (udpSecret != null)
                            Array.Clear(udpSecret, 0, udpSecret.Length);
                        if (aesKey != null)
                            Array.Clear(aesKey, 0, aesKey.Length);
                        if (result.IpConfig != null)
                            result.IpConfig.ClearSensitiveMaterial();
                    }
                }
            }

            return result;
        }

        private static KerioUdpSecretHandshakeResult RegisterUdpSecret(
            KerioTlsConnection controlConnection,
            KerioUdpSession udp,
            byte[] secret,
            int maxAttempts,
            int retryIntervalMilliseconds)
        {
            KerioUdpSecretHandshakeResult result = new KerioUdpSecretHandshakeResult();
            result.RemoteAddress = udp.RemoteEndPoint.Address.ToString();
            result.RemotePort = udp.RemoteEndPoint.Port;
            result.LocalPort = udp.LocalPort;
            result.DatagramLength = KerioUdpSecretHandshake.DatagramLength;
            result.SafeHeaderHex = "4B00010000";

            byte[] datagram = KerioUdpSecretHandshake.BuildDatagram(secret);
            try
            {
                for (int attempt = 1; attempt <= maxAttempts && !result.SecretReceived && !result.ServerRejected; attempt++)
                {
                    int sent = udp.Send(datagram);
                    result.DatagramsSent++;
                    result.LastDatagramBytesSent = sent;

                    Stopwatch wait = Stopwatch.StartNew();
                    while (wait.ElapsedMilliseconds < retryIntervalMilliseconds &&
                           !result.SecretReceived &&
                           !result.ServerRejected)
                    {
                        int remaining = retryIntervalMilliseconds - (int)wait.ElapsedMilliseconds;
                        if (remaining < 200)
                            remaining = 200;
                        controlConnection.SetReceiveTimeout(remaining);

                        KerioProtocol.Frame frame;
                        try
                        {
                            frame = controlConnection.Receive();
                        }
                        catch (EndOfStreamException)
                        {
                            result.ControlConnectionClosed = true;
                            return result;
                        }
                        catch (IOException ex)
                        {
                            if (KerioTlsConnection.IsReadTimeout(ex))
                                break;
                            throw;
                        }

                        KerioCapturedFrame captured = KerioCapturedFrame.Create(frame);
                        result.ControlFrames.Add(captured);

                        if (frame.Type == (byte)KerioProtocol.MessageType.SecretReceived)
                        {
                            result.SecretReceived = true;
                            result.SecretReceivedPayloadLength = frame.Payload == null ? 0 : frame.Payload.Length;
                            break;
                        }

                        if (frame.Type == (byte)KerioProtocol.MessageType.Error)
                        {
                            result.ServerRejected = true;
                            result.ErrorPayloadHex = KerioProtocol.ToHex(frame.Payload);
                            break;
                        }
                    }
                }
            }
            finally
            {
                Array.Clear(datagram, 0, datagram.Length);
            }

            return result;
        }

        private static void CaptureUdpData(
            KerioUdpSession udp,
            byte[] aesKey,
            int passiveCaptureMilliseconds,
            KerioPhase5CryptoDiscoveryResult result)
        {
            Stopwatch capture = Stopwatch.StartNew();
            while (capture.ElapsedMilliseconds < passiveCaptureMilliseconds)
            {
                int remaining = passiveCaptureMilliseconds - (int)capture.ElapsedMilliseconds;
                int timeout = remaining > 750 ? 750 : remaining;
                if (timeout < 1)
                    break;

                byte[] datagram;
                if (!udp.TryReceive(timeout, out datagram))
                    continue;

                try
                {
                    KerioUdpDatagramInfo info = KerioUdpDataProtocol.Inspect(datagram, aesKey);
                    result.UdpDatagrams.Add(info);
                    result.UdpDatagramsObserved++;

                    if (info.Kind == KerioUdpDatagramKind.Data)
                    {
                        result.DataDatagramsObserved++;
                        if (info.DecryptionSucceeded)
                            result.DataDecryptSuccessCount++;
                        else if (info.DecryptionAttempted)
                            result.DataDecryptFailureCount++;
                    }
                    else if (info.Kind == KerioUdpDatagramKind.KeepAlive)
                    {
                        result.KeepAliveDatagramsObserved++;
                    }
                }
                finally
                {
                    Array.Clear(datagram, 0, datagram.Length);
                }
            }
        }

        private static void FillCertificate(KerioPhase5CryptoDiscoveryResult result, X509Certificate2 certificate)
        {
            CertificateFingerprints fingerprints = certificate == null
                ? new CertificateFingerprints(string.Empty, string.Empty)
                : KerioTlsConnection.GetFingerprints(certificate);
            result.CertificateSubject = certificate == null ? string.Empty : certificate.Subject;
            result.CertificateMd5 = fingerprints.Md5;
            result.CertificateSha256 = fingerprints.Sha256;
        }
    }

    public enum KerioPhase5CryptoDiscoveryStatus
    {
        Unknown = 0,
        SuccessNoData = 1,
        SuccessDecryptedData = 2,
        CryptoSelfTestFailed = 3,
        AuthenticationFailed = 4,
        UnexpectedResponse = 5,
        ProtocolVersionMismatch = 6,
        ConfigRejected = 7,
        ConfigNotReceived = 8,
        UdpSecretMissing = 9,
        UdpEndpointUnavailable = 10,
        UdpRejected = 11,
        UdpNotConfirmed = 12,
        UdpKeepAliveFailed = 13,
        DataDecryptFailed = 14
    }

    public sealed class KerioPhase5CryptoDiscoveryResult
    {
        public KerioPhase5CryptoDiscoveryResult()
        {
            ControlFrames = new List<KerioCapturedFrame>();
            UdpDatagrams = new List<KerioUdpDatagramInfo>();
        }

        public string Host { get; set; }
        public int Port { get; set; }
        public string Username { get; set; }
        public KerioAesGcmSelfTestResult CryptoSelfTest { get; set; }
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
        public string UdpRemoteAddress { get; set; }
        public int UdpRemotePort { get; set; }
        public int UdpLocalPort { get; set; }
        public KerioUdpSecretHandshakeResult UdpRegistration { get; set; }
        public bool UdpKeepAliveSent { get; set; }
        public int UdpKeepAliveBytesSent { get; set; }
        public string UdpKeepAliveHex { get; set; }
        public int PassiveCaptureMilliseconds { get; set; }
        public int UdpDatagramsObserved { get; set; }
        public int KeepAliveDatagramsObserved { get; set; }
        public int DataDatagramsObserved { get; set; }
        public int DataDecryptSuccessCount { get; set; }
        public int DataDecryptFailureCount { get; set; }
        public List<KerioUdpDatagramInfo> UdpDatagrams { get; private set; }
        public KerioPhase5CryptoDiscoveryStatus Status { get; set; }
        public string Message { get; set; }

        public bool BidirectionalKeyValidated
        {
            get { return DataDecryptSuccessCount > 0; }
        }

        public bool IsSuccess
        {
            get
            {
                return Status == KerioPhase5CryptoDiscoveryStatus.SuccessNoData ||
                       Status == KerioPhase5CryptoDiscoveryStatus.SuccessDecryptedData;
            }
        }
    }
}
