using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Phase 6 sends exactly one synthetic encrypted ICMP Echo request through
    /// the Kerio UDP DATA channel. It does not create a virtual adapter, change
    /// routes/DNS, scan hosts, or forward user traffic.
    /// </summary>
    public static class KerioPhase6EncryptedProbe
    {
        public static KerioPhase6EncryptedProbeResult Run(
            string host,
            int port,
            string username,
            string password,
            string fingerprint,
            string requestedProbeTarget,
            int connectTimeoutMilliseconds,
            int configFrameTimeoutMilliseconds,
            int maxConfigFrames,
            int udpMaxAttempts,
            int responseCaptureMilliseconds)
        {
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentException("Username is required.", "username");
            if (password == null)
                throw new ArgumentNullException("password");
            if (string.IsNullOrWhiteSpace(fingerprint))
                throw new ArgumentException("Certificate fingerprint is required for Phase 6.", "fingerprint");
            if (configFrameTimeoutMilliseconds < 500) configFrameTimeoutMilliseconds = 500;
            if (maxConfigFrames < 1) maxConfigFrames = 1;
            if (maxConfigFrames > 16) maxConfigFrames = 16;
            if (udpMaxAttempts < 1) udpMaxAttempts = 1;
            if (udpMaxAttempts > 10) udpMaxAttempts = 10;
            if (responseCaptureMilliseconds < 1000) responseCaptureMilliseconds = 1000;
            if (responseCaptureMilliseconds > 30000) responseCaptureMilliseconds = 30000;

            KerioPhase6EncryptedProbeResult result = new KerioPhase6EncryptedProbeResult();
            result.Host = host;
            result.Port = port;
            result.Username = username;
            result.ResponseCaptureMilliseconds = responseCaptureMilliseconds;

            result.CryptoSelfTest = KerioAesGcmCng.RunSelfTest();
            if (result.CryptoSelfTest == null || !result.CryptoSelfTest.Passed)
            {
                result.Status = KerioPhase6EncryptedProbeStatus.CryptoSelfTestFailed;
                result.Message = "Windows CNG AES-GCM self-test failed; network authentication was not attempted.";
                return result;
            }

            using (KerioTlsConnection connection = KerioTlsConnection.Connect(
                host, port, fingerprint, false, connectTimeoutMilliseconds))
            {
                FillCertificate(result, connection.RemoteCertificate);

                connection.SendVersion(KerioProtocol.ClientProtocolVersion);
                KerioProtocol.Frame versionResponse = connection.Receive();
                result.VersionResponseType = versionResponse.Type;
                result.VersionResponsePayloadHex = KerioProtocol.ToHex(versionResponse.Payload);
                if (versionResponse.Type != (byte)KerioProtocol.MessageType.Version ||
                    versionResponse.Payload == null || versionResponse.Payload.Length != 1)
                {
                    result.Status = KerioPhase6EncryptedProbeStatus.UnexpectedResponse;
                    result.Message = string.Format("Unexpected VERSION response: type=0x{0:X2}, payload={1}.", versionResponse.Type, result.VersionResponsePayloadHex);
                    return result;
                }

                result.ServerProtocolVersion = versionResponse.Payload[0];
                if (result.ServerProtocolVersion.Value != KerioProtocol.ClientProtocolVersion)
                {
                    result.Status = KerioPhase6EncryptedProbeStatus.ProtocolVersionMismatch;
                    result.Message = string.Format("Server protocol version is {0}; this diagnostic expects version {1}.", result.ServerProtocolVersion.Value, KerioProtocol.ClientProtocolVersion);
                    return result;
                }

                connection.Send((byte)KerioProtocol.MessageType.Username, KerioProtocol.EncodeNullTerminatedUtf8(username));
                KerioProtocol.Frame usernameResponse = connection.Receive();
                result.UsernameResponseType = usernameResponse.Type;
                result.UsernameResponsePayloadHex = KerioProtocol.ToHex(usernameResponse.Payload);
                if (usernameResponse.Type != (byte)KerioProtocol.MessageType.Ok)
                {
                    result.Status = usernameResponse.Type == (byte)KerioProtocol.MessageType.Error
                        ? KerioPhase6EncryptedProbeStatus.AuthenticationFailed
                        : KerioPhase6EncryptedProbeStatus.UnexpectedResponse;
                    result.Message = string.Format("USERNAME stage failed: type=0x{0:X2}, payload={1}.", usernameResponse.Type, result.UsernameResponsePayloadHex);
                    return result;
                }

                connection.Send((byte)KerioProtocol.MessageType.Password, KerioProtocol.EncodeNullTerminatedUtf8(password));
                KerioProtocol.Frame passwordResponse = connection.Receive();
                result.PasswordResponseType = passwordResponse.Type;
                result.PasswordResponsePayloadHex = KerioProtocol.ToHex(passwordResponse.Payload);
                if (passwordResponse.Type != (byte)KerioProtocol.MessageType.Ok)
                {
                    result.Status = passwordResponse.Type == (byte)KerioProtocol.MessageType.Error
                        ? KerioPhase6EncryptedProbeStatus.AuthenticationFailed
                        : KerioPhase6EncryptedProbeStatus.UnexpectedResponse;
                    result.Message = string.Format("PASSWORD stage failed: type=0x{0:X2}, payload={1}.", passwordResponse.Type, result.PasswordResponsePayloadHex);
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
                        result.CipherSlot = request.CipherId;
                        result.QueryIpConfigPayloadLength = KerioIpConfigRequest.PayloadLength;
                        result.QueryIpConfigSafeDescription = request.GetSafeHeaderDescription();
                        connection.Send((byte)KerioProtocol.MessageType.QueryIpConfig, request.GetPayloadForSend());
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
                                result.Status = KerioPhase6EncryptedProbeStatus.ConfigNotReceived;
                                result.Message = "Server closed the TLS control connection before R_IPCONFIG.";
                                return result;
                            }
                            catch (IOException ex)
                            {
                                if (KerioTlsConnection.IsReadTimeout(ex))
                                {
                                    result.ConfigReadTimedOut = true;
                                    result.Status = KerioPhase6EncryptedProbeStatus.ConfigNotReceived;
                                    result.Message = "Timed out waiting for R_IPCONFIG after Q_IPCONFIG.";
                                    return result;
                                }
                                throw;
                            }

                            result.ControlFrames.Add(KerioCapturedFrame.Create(frame));
                            if (frame.Type == (byte)KerioProtocol.MessageType.Error)
                            {
                                result.Status = KerioPhase6EncryptedProbeStatus.ConfigRejected;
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
                            result.Status = KerioPhase6EncryptedProbeStatus.ConfigNotReceived;
                            result.Message = result.IpConfig == null
                                ? "R_IPCONFIG was not received."
                                : "R_IPCONFIG was received but could not be decoded: " + result.IpConfig.Error;
                            return result;
                        }

                        result.AssignedVpnIp = result.IpConfig.IpAddress;
                        result.AssignedSubnetMask = result.IpConfig.SubnetMask;
                        bool autoSelected;
                        try
                        {
                            result.ProbeTargetIp = KerioEncryptedProbe.ResolveTarget(
                                result.AssignedVpnIp,
                                result.AssignedSubnetMask,
                                requestedProbeTarget,
                                out autoSelected);
                            result.ProbeTargetAutoSelected = autoSelected;
                        }
                        catch (Exception ex)
                        {
                            result.Status = KerioPhase6EncryptedProbeStatus.InvalidProbeTarget;
                            result.Message = ex.Message;
                            return result;
                        }

                        result.UdpSecretSha256 = result.IpConfig.UdpSecretSha256;
                        udpSecret = result.IpConfig.GetUdpSecretCopy();
                        result.IpConfig.ClearSensitiveMaterial();
                        if (udpSecret == null || udpSecret.Length != KerioUdpSecretHandshake.SecretLength)
                        {
                            result.Status = KerioPhase6EncryptedProbeStatus.UdpSecretMissing;
                            result.Message = "R_IPCONFIG did not contain the expected 128-byte UDP session secret.";
                            return result;
                        }

                        IPEndPoint remote = connection.GetRemoteEndPoint();
                        if (remote == null || remote.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                        {
                            result.Status = KerioPhase6EncryptedProbeStatus.UdpEndpointUnavailable;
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
                                    ? KerioPhase6EncryptedProbeStatus.UdpRejected
                                    : KerioPhase6EncryptedProbeStatus.UdpNotConfirmed;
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
                                result.Status = KerioPhase6EncryptedProbeStatus.UdpKeepAliveFailed;
                                result.Message = "The UDP keepalive datagram was not sent in full.";
                                return result;
                            }

                            using (KerioEncryptedProbePacket probe = KerioEncryptedProbe.BuildIcmpEcho(
                                aesKey,
                                result.CipherSlot,
                                result.AssignedVpnIp,
                                result.ProbeTargetIp,
                                1U))
                            {
                                result.ProbePacketSequence = probe.PacketSequence;
                                result.ProbeIcmpIdentifier = probe.IcmpIdentifier;
                                result.ProbeIcmpSequence = probe.IcmpSequence;
                                result.ProbeKerioChecksumHex = probe.KerioChecksum.ToString("X4");
                                result.ProbePlaintextLength = probe.PlaintextLength;
                                result.ProbeCiphertextLength = probe.CiphertextLength;
                                result.ProbeDatagramLength = probe.DatagramLength;
                                result.ProbeSafeOuterHeaderHex = probe.SafeOuterHeaderHex;

                                byte[] datagram = probe.GetDatagramForSend();
                                try
                                {
                                    result.ProbeBytesSent = udp.Send(datagram);
                                    result.ProbeSent = result.ProbeBytesSent == datagram.Length;
                                }
                                finally
                                {
                                    Array.Clear(datagram, 0, datagram.Length);
                                }
                            }

                            if (!result.ProbeSent)
                            {
                                result.Status = KerioPhase6EncryptedProbeStatus.ProbeSendFailed;
                                result.Message = "The encrypted Phase 6 probe datagram was not sent in full.";
                                return result;
                            }

                            CaptureUdpResponses(udp, aesKey, responseCaptureMilliseconds, result);
                        }

                        if (result.MatchingIcmpEchoReplyObserved)
                        {
                            result.Status = KerioPhase6EncryptedProbeStatus.SuccessEchoReply;
                            result.Message = "A matching ICMP Echo Reply was received and authenticated through the Kerio encrypted UDP DATA channel.";
                        }
                        else if (result.DataDecryptSuccessCount > 0)
                        {
                            result.Status = KerioPhase6EncryptedProbeStatus.SuccessDecryptedData;
                            result.Message = "Encrypted server DATA authenticated/decrypted successfully, although no matching ICMP Echo Reply was observed.";
                        }
                        else if (result.DataDatagramsObserved > 0)
                        {
                            result.Status = KerioPhase6EncryptedProbeStatus.DataDecryptFailed;
                            result.Message = "Kerio DATA arrived after the probe, but none authenticated with the negotiated AES key.";
                        }
                        else
                        {
                            result.Status = KerioPhase6EncryptedProbeStatus.InconclusiveNoData;
                            result.Message = "One encrypted ICMP probe was transmitted, but no UDP DATA reply arrived. This is inconclusive: the selected host may not answer ICMP.";
                        }
                    }
                    finally
                    {
                        if (udpSecret != null) Array.Clear(udpSecret, 0, udpSecret.Length);
                        if (aesKey != null) Array.Clear(aesKey, 0, aesKey.Length);
                        if (result.IpConfig != null) result.IpConfig.ClearSensitiveMaterial();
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
                    while (wait.ElapsedMilliseconds < retryIntervalMilliseconds && !result.SecretReceived && !result.ServerRejected)
                    {
                        int remaining = retryIntervalMilliseconds - (int)wait.ElapsedMilliseconds;
                        if (remaining < 200) remaining = 200;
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
                            if (KerioTlsConnection.IsReadTimeout(ex)) break;
                            throw;
                        }

                        result.ControlFrames.Add(KerioCapturedFrame.Create(frame));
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

        private static void CaptureUdpResponses(
            KerioUdpSession udp,
            byte[] aesKey,
            int captureMilliseconds,
            KerioPhase6EncryptedProbeResult result)
        {
            Stopwatch capture = Stopwatch.StartNew();
            while (capture.ElapsedMilliseconds < captureMilliseconds)
            {
                int remaining = captureMilliseconds - (int)capture.ElapsedMilliseconds;
                int timeout = remaining > 750 ? 750 : remaining;
                if (timeout < 1) break;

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
                        {
                            result.DataDecryptSuccessCount++;
                            if (IsMatchingIcmpEchoReply(info, result))
                                result.MatchingIcmpEchoReplyObserved = true;
                        }
                        else if (info.DecryptionAttempted)
                        {
                            result.DataDecryptFailureCount++;
                        }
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

        private static bool IsMatchingIcmpEchoReply(KerioUdpDatagramInfo info, KerioPhase6EncryptedProbeResult result)
        {
            return info != null &&
                   info.DecryptionSucceeded &&
                   info.EtherType == 0x0800 &&
                   info.IpProtocol == 1 &&
                   info.IcmpType == 0 &&
                   info.IcmpCode == 0 &&
                   info.IcmpIdentifier == result.ProbeIcmpIdentifier &&
                   info.IcmpSequence == result.ProbeIcmpSequence &&
                   string.Equals(info.SourceIp, result.ProbeTargetIp, StringComparison.OrdinalIgnoreCase) &&
                   string.Equals(info.DestinationIp, result.AssignedVpnIp, StringComparison.OrdinalIgnoreCase);
        }

        private static void FillCertificate(KerioPhase6EncryptedProbeResult result, X509Certificate2 certificate)
        {
            CertificateFingerprints fingerprints = certificate == null
                ? new CertificateFingerprints(string.Empty, string.Empty)
                : KerioTlsConnection.GetFingerprints(certificate);
            result.CertificateSubject = certificate == null ? string.Empty : certificate.Subject;
            result.CertificateMd5 = fingerprints.Md5;
            result.CertificateSha256 = fingerprints.Sha256;
        }
    }

    public enum KerioPhase6EncryptedProbeStatus
    {
        Unknown = 0,
        SuccessEchoReply = 1,
        SuccessDecryptedData = 2,
        InconclusiveNoData = 3,
        CryptoSelfTestFailed = 4,
        AuthenticationFailed = 5,
        UnexpectedResponse = 6,
        ProtocolVersionMismatch = 7,
        ConfigRejected = 8,
        ConfigNotReceived = 9,
        InvalidProbeTarget = 10,
        UdpSecretMissing = 11,
        UdpEndpointUnavailable = 12,
        UdpRejected = 13,
        UdpNotConfirmed = 14,
        UdpKeepAliveFailed = 15,
        ProbeSendFailed = 16,
        DataDecryptFailed = 17
    }

    public sealed class KerioPhase6EncryptedProbeResult
    {
        public KerioPhase6EncryptedProbeResult()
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
        public string AssignedVpnIp { get; set; }
        public string AssignedSubnetMask { get; set; }
        public string UdpSecretSha256 { get; set; }
        public byte CipherSlot { get; set; }
        public string UdpRemoteAddress { get; set; }
        public int UdpRemotePort { get; set; }
        public int UdpLocalPort { get; set; }
        public KerioUdpSecretHandshakeResult UdpRegistration { get; set; }
        public bool UdpKeepAliveSent { get; set; }
        public int UdpKeepAliveBytesSent { get; set; }
        public string UdpKeepAliveHex { get; set; }
        public string ProbeTargetIp { get; set; }
        public bool ProbeTargetAutoSelected { get; set; }
        public uint ProbePacketSequence { get; set; }
        public ushort ProbeIcmpIdentifier { get; set; }
        public ushort ProbeIcmpSequence { get; set; }
        public string ProbeKerioChecksumHex { get; set; }
        public int ProbePlaintextLength { get; set; }
        public int ProbeCiphertextLength { get; set; }
        public int ProbeDatagramLength { get; set; }
        public string ProbeSafeOuterHeaderHex { get; set; }
        public bool ProbeSent { get; set; }
        public int ProbeBytesSent { get; set; }
        public int ResponseCaptureMilliseconds { get; set; }
        public int UdpDatagramsObserved { get; set; }
        public int KeepAliveDatagramsObserved { get; set; }
        public int DataDatagramsObserved { get; set; }
        public int DataDecryptSuccessCount { get; set; }
        public int DataDecryptFailureCount { get; set; }
        public bool MatchingIcmpEchoReplyObserved { get; set; }
        public List<KerioUdpDatagramInfo> UdpDatagrams { get; private set; }
        public KerioPhase6EncryptedProbeStatus Status { get; set; }
        public string Message { get; set; }

        public bool IsStrongSuccess
        {
            get { return Status == KerioPhase6EncryptedProbeStatus.SuccessEchoReply; }
        }
    }
}
