using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Phase 12 keeps the recovered Kerio 4090 tunnel online until the caller
    /// cancels it. It forwards normal IPv4 traffic for the assigned VPN subnet
    /// plus explicit non-default IPv4 networks supplied by Kerio ROUTES,
    /// maintains UDP and TLS keepalives, uses a replay window, and removes the
    /// Wintun adapter/routes on disconnect. It also applies Kerio DNS only to
    /// the temporary Wintun adapter and restores it by deleting the adapter.
    ///
    /// Deliberate limits in this phase: no default route, no global NRPT/DNS
    /// search policy, and no IPv6. Phase 12 uses the production re-key policy
    /// recovered from the official Kerio 9.6.1 client: inspect per-cipher
    /// traffic counters every 30 seconds and rotate when TX or RX exceeds
    /// 32 MiB. Both cipher slots coexist during transition and the new slot is
    /// promoted only after R_KEYCHANGE. Unexpected server-initiated
    /// Q_KEYCHANGE still stops safely so it cannot silently desynchronize keys.
    /// </summary>
    public static class KerioPhase12StableTunnel
    {
        public const string AdapterName = "KnightVPN";
        private const int UdpKeepAliveMilliseconds = 4000;
        private const int ControlKeepAliveMilliseconds = 60000;
        private const int ControlKeepAliveReplyTimeoutMilliseconds = 12000;
        private const int ControlKeepAliveFailureLimit = 3;
        // Fix 4: capture the initial ROUTES frame before declaring Connected, but
        // do NOT continuously poll SslStream with short transport timeouts. On
        // .NET Framework 4.7.2 repeated short ReceiveTimeout cycles can disturb
        // SslStream's internal TLS record buffering and desynchronize the Kerio
        // frame boundary (observed as false magic 0x00). Normal control reads are
        // therefore performed only during keepalive/re-key exchanges after the
        // one-time startup ROUTES synchronization.
        private const int InitialRouteCaptureMilliseconds = 3000;
        private const int InitialRouteReadyWaitMilliseconds = 10000;
        private const int HealthWatchdogIntervalMilliseconds = 30000;
        private const int HealthWatchdogFailureLimit = 3;
        // Kerio does not necessarily terminate an already-established VPN
        // session immediately when an administrator removes the user's VPN
        // right. Revalidate authorization with a short secondary login probe.
        // The probe stops after PASSWORD and never requests an IP/UDP secret,
        // so it does not create a second tunnel.
        private const int AuthorizationWatchdogIntervalMilliseconds = 15000;
        private const int AuthorizationProbeTimeoutMilliseconds = 7000;
        // Recovered from the official Kerio 9.6.1 Linux client: it checks
        // cipher traffic counters every 30 seconds and rotates when either
        // direction exceeds 0x02000000 bytes (32 MiB).
        private const int AutomaticRekeyCheckMilliseconds = 30000;
        private const long AutomaticRekeyThresholdBytes = 0x02000000L;

        public static KerioPhase12Result Run(
            string host,
            int port,
            string username,
            string password,
            string fingerprint,
            string requestedHealthTarget,
            string requestedDnsTestName,
            bool enableAutomaticRekey,
            CancellationToken cancellationToken,
            Action<KerioPhase12Progress> progressCallback)
        {
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentException("Username is required.", "username");
            if (password == null)
                throw new ArgumentNullException("password");
            if (string.IsNullOrWhiteSpace(fingerprint))
                throw new ArgumentException("Certificate fingerprint is required for Phase 12.", "fingerprint");

            KerioPhase12Result result = new KerioPhase12Result();
            result.Host = host;
            result.Port = port;
            result.Username = username;
            result.AdapterName = AdapterName;
            result.DnsTestNameRequested = requestedDnsTestName == null ? string.Empty : requestedDnsTestName.Trim();
            result.AutomaticRekeyEnabled = enableAutomaticRekey;
            result.AutomaticRekeyCheckMilliseconds = AutomaticRekeyCheckMilliseconds;
            result.AutomaticRekeyThresholdBytes = AutomaticRekeyThresholdBytes;
            result.ProcessArchitecture = WindowsArchitectureInfo.GetDescription();
            result.IsAdministrator = WindowsTunnelConfigurator.IsAdministrator();
            result.StartedUtc = DateTime.UtcNow;

            if (!result.IsAdministrator)
            {
                result.Status = KerioPhase12Status.AdministratorRequired;
                result.Message = "Phase 12 requires Administrator rights.";
                return result;
            }

            result.WintunDllPresent = WintunAdapter.IsDllPresent(AppDomain.CurrentDomain.BaseDirectory);
            if (!result.WintunDllPresent)
            {
                result.Status = KerioPhase12Status.WintunMissing;
                result.Message = "wintun.dll is missing next to KnightVPN.Client.exe. Run Prepare-Wintun.cmd.";
                return result;
            }

            result.CryptoSelfTest = KerioAesGcmCng.RunSelfTest();
            if (result.CryptoSelfTest == null || !result.CryptoSelfTest.Passed)
            {
                result.Status = KerioPhase12Status.CryptoSelfTestFailed;
                result.Message = "Windows CNG AES-GCM self-test failed.";
                return result;
            }

            Report(progressCallback, result, "Connecting", "Opening Kerio TLS control channel...");

            using (KerioTlsConnection connection = KerioTlsConnection.Connect(
                host, port, fingerprint, false, 15000))
            {
                result.TlsAttemptCount = connection.TlsAttemptCount;
                result.NegotiatedTlsProtocol = connection.NegotiatedTlsProtocol;
                result.TcpRemoteAddress = connection.ConnectedRemoteAddress;
                FillCertificate(result, connection.RemoteCertificate);

                AuthenticateAndNegotiate(connection, username, password, result);
                if (!result.AuthenticationSucceeded)
                    return result;

                using (KerioIpConfigRequest request = KerioIpConfigRequest.CreateProtocolV4())
                {
                    byte[] aesKey = null;
                    byte[] udpSecret = null;
                    KerioCipherSet cipherSet = null;
                    try
                    {
                        aesKey = request.GetAesKeyCopy();
                        result.CipherSlot = request.CipherId;
                        cipherSet = new KerioCipherSet();
                        cipherSet.AddInitial(result.CipherSlot, aesKey);
                        result.QueryIpConfigPayloadLength = KerioIpConfigRequest.PayloadLength;
                        result.QueryIpConfigSafeDescription = request.GetSafeHeaderDescription();
                        connection.Send((byte)KerioProtocol.MessageType.QueryIpConfig, request.GetPayloadForSend());
                        result.QueryIpConfigSent = true;

                        ReadInitialConfig(connection, result);
                        if (result.IpConfig == null || !result.IpConfig.IsValid)
                        {
                            result.Status = KerioPhase12Status.ConfigNotReceived;
                            result.Message = result.IpConfig == null
                                ? "R_IPCONFIG was not received."
                                : "R_IPCONFIG could not be decoded: " + result.IpConfig.Error;
                            return result;
                        }

                        result.AssignedVpnIp = result.IpConfig.IpAddress;
                        result.AssignedSubnetMask = result.IpConfig.SubnetMask;
                        result.UdpSecretSha256 = result.IpConfig.UdpSecretSha256;
                        result.VpnSubnet = GetNetworkAddress(result.AssignedVpnIp, result.AssignedSubnetMask);

                        udpSecret = result.IpConfig.GetUdpSecretCopy();
                        result.IpConfig.ClearSensitiveMaterial();
                        if (udpSecret == null || udpSecret.Length != KerioUdpSecretHandshake.SecretLength)
                        {
                            result.Status = KerioPhase12Status.UdpSecretMissing;
                            result.Message = "R_IPCONFIG did not contain the expected UDP secret.";
                            return result;
                        }

                        IPEndPoint remote = connection.GetRemoteEndPoint();
                        if (remote == null || remote.AddressFamily != AddressFamily.InterNetwork)
                        {
                            result.Status = KerioPhase12Status.UdpEndpointUnavailable;
                            result.Message = "Could not determine the Kerio IPv4 UDP endpoint.";
                            return result;
                        }

                        using (KerioUdpSession udp = KerioUdpSession.Open(remote))
                        {
                            result.UdpRemoteAddress = remote.Address.ToString();
                            result.UdpRemotePort = remote.Port;
                            result.UdpLocalPort = udp.LocalPort;

                            result.UdpRegistration = RegisterUdpSecret(connection, udp, udpSecret, 5, result);
                            if (!result.UdpRegistration.SecretReceived)
                            {
                                result.Status = result.UdpRegistration.ServerRejected
                                    ? KerioPhase12Status.UdpRejected
                                    : KerioPhase12Status.UdpNotConfirmed;
                                result.Message = "Kerio UDP registration was not confirmed.";
                                return result;
                            }

                            byte[] initialKeepAlive = KerioUdpDataProtocol.BuildKeepAliveDatagram();
                            try { result.InitialKeepAliveBytes = udp.Send(initialKeepAlive); }
                            finally { Array.Clear(initialKeepAlive, 0, initialKeepAlive.Length); }

                            // Kerio commonly sends ROUTES immediately after the UDP secret
                            // registration acknowledgement. Phase 12 Fix 1 stopped reading
                            // TLS at SECRET_RECEIVED, so ROUTES could sit unread until the
                            // first 60-second keepalive. Drain that initial control burst now.
                            CaptureInitialControlFramesAfterUdpRegistration(
                                connection,
                                result,
                                InitialRouteCaptureMilliseconds);
                            if (result.ControlConnectionClosed || result.ServerErrorObserved)
                            {
                                result.Status = result.ControlConnectionClosed
                                    ? KerioPhase12Status.ControlConnectionClosed
                                    : KerioPhase12Status.UnexpectedResponse;
                                result.Message = string.IsNullOrWhiteSpace(result.TerminationReason)
                                    ? "Kerio control channel failed while synchronizing initial ROUTES."
                                    : result.TerminationReason;
                                return result;
                            }

                            using (WintunAdapter adapter = WintunAdapter.Create(AdapterName))
                            {
                                result.WintunAdapterCreated = true;
                                result.WintunDriverVersion = WintunAdapter.GetRunningDriverVersionSafe();

                                result.AdapterConfiguration = WindowsTunnelConfigurator.ConfigureIpv4(
                                    AdapterName,
                                    result.AssignedVpnIp,
                                    result.AssignedSubnetMask);
                                result.AdapterConfigured = result.AdapterConfiguration != null && result.AdapterConfiguration.ExitCode == 0;
                                if (!result.AdapterConfigured)
                                {
                                    result.Status = KerioPhase12Status.AdapterConfigurationFailed;
                                    result.Message = "Wintun was created, but Windows IPv4 configuration failed.";
                                    return result;
                                }

                                int interfaceIndex;
                                string operationalStatus;
                                result.AdapterReady = WindowsTunnelConfigurator.WaitForIpv4Ready(
                                    AdapterName,
                                    result.AssignedVpnIp,
                                    7000,
                                    out interfaceIndex,
                                    out operationalStatus);
                                result.AdapterInterfaceIndex = interfaceIndex;
                                result.AdapterOperationalStatus = operationalStatus;
                                if (!result.AdapterReady)
                                {
                                    result.Status = KerioPhase12Status.AdapterConfigurationFailed;
                                    result.Message = "Windows did not report the Wintun IPv4 address ready.";
                                    return result;
                                }

                                ApplyLatestRoutes(result);

                                result.DnsConfiguration = WindowsKerioDnsManager.Configure(
                                    AdapterName,
                                    result.AdapterInterfaceIndex,
                                    result.IpConfig.Dns1,
                                    result.IpConfig.Dns2,
                                    result.IpConfig.DnsSuffix,
                                    result.AssignedVpnIp,
                                    result.AssignedSubnetMask);
                                result.DnsConfigured = result.DnsConfiguration != null && result.DnsConfiguration.Success;

                                bool autoSelected;
                                result.HealthTarget = ResolveHealthTarget(result, requestedHealthTarget, out autoSelected);
                                result.HealthTargetAutoSelected = autoSelected;

                                result.ConnectedUtc = DateTime.UtcNow;
                                Report(progressCallback, result, "Initializing",
                                    "Wintun and DNS are ready; synchronizing Kerio ROUTES before declaring the tunnel connected...");

                                try
                                {
                                    RunPersistentForwarding(
                                        connection,
                                        adapter,
                                        udp,
                                        cipherSet,
                                        result,
                                        host,
                                        port,
                                        username,
                                        password,
                                        fingerprint,
                                        cancellationToken,
                                        progressCallback);
                                }
                                finally
                                {
                                    WindowsKerioDnsManager.Clear(AdapterName, result.AdapterInterfaceIndex);
                                    result.DnsClearedOnDisconnect = true;
                                    WindowsKerioRouteManager.Remove(AdapterName, result.AppliedRoutes);
                                    result.RoutesRemovedOnDisconnect = true;
                                }
                            }
                            result.WintunAdapterRemoved = true;
                        }
                    }
                    finally
                    {
                        if (udpSecret != null) Array.Clear(udpSecret, 0, udpSecret.Length);
                        if (cipherSet != null) cipherSet.Dispose();
                        if (aesKey != null) Array.Clear(aesKey, 0, aesKey.Length);
                        if (result.IpConfig != null) result.IpConfig.ClearSensitiveMaterial();
                    }
                }
            }

            result.EndedUtc = DateTime.UtcNow;
            if (result.Status == KerioPhase12Status.Connected || result.Status == KerioPhase12Status.Disconnecting)
            {
                result.Status = KerioPhase12Status.Disconnected;
                result.Message = "Disconnected cleanly; Wintun adapter removed.";
            }
            else if (!string.IsNullOrWhiteSpace(result.TerminationReason))
            {
                result.Message = result.TerminationReason;
            }
            return result;
        }

        private static void AuthenticateAndNegotiate(
            KerioTlsConnection connection,
            string username,
            string password,
            KerioPhase12Result result)
        {
            connection.SendVersion(KerioProtocol.ClientProtocolVersion);
            KerioProtocol.Frame versionResponse = connection.Receive();
            result.VersionResponseType = versionResponse.Type;
            result.VersionResponsePayloadHex = KerioProtocol.ToHex(versionResponse.Payload);
            if (versionResponse.Type != (byte)KerioProtocol.MessageType.Version ||
                versionResponse.Payload == null || versionResponse.Payload.Length != 1)
            {
                result.Status = KerioPhase12Status.UnexpectedResponse;
                result.Message = "Unexpected Kerio VERSION response.";
                return;
            }

            result.ServerProtocolVersion = versionResponse.Payload[0];
            if (result.ServerProtocolVersion.Value != KerioProtocol.ClientProtocolVersion)
            {
                result.Status = KerioPhase12Status.ProtocolVersionMismatch;
                result.Message = "Kerio protocol version mismatch.";
                return;
            }

            connection.Send((byte)KerioProtocol.MessageType.Username, KerioProtocol.EncodeNullTerminatedUtf8(username));
            KerioProtocol.Frame usernameResponse = connection.Receive();
            result.UsernameResponseType = usernameResponse.Type;
            result.UsernameResponsePayloadHex = KerioProtocol.ToHex(usernameResponse.Payload);
            if (usernameResponse.Type != (byte)KerioProtocol.MessageType.Ok)
            {
                result.Status = usernameResponse.Type == (byte)KerioProtocol.MessageType.Error
                    ? KerioPhase12Status.AuthenticationFailed
                    : KerioPhase12Status.UnexpectedResponse;
                result.Message = "Kerio USERNAME stage failed.";
                return;
            }

            connection.Send((byte)KerioProtocol.MessageType.Password, KerioProtocol.EncodeNullTerminatedUtf8(password));
            KerioProtocol.Frame passwordResponse = connection.Receive();
            result.PasswordResponseType = passwordResponse.Type;
            result.PasswordResponsePayloadHex = KerioProtocol.ToHex(passwordResponse.Payload);
            if (passwordResponse.Type != (byte)KerioProtocol.MessageType.Ok)
            {
                result.Status = passwordResponse.Type == (byte)KerioProtocol.MessageType.Error
                    ? KerioPhase12Status.AuthenticationFailed
                    : KerioPhase12Status.UnexpectedResponse;
                result.Message = "Kerio PASSWORD stage failed.";
                return;
            }

            result.AuthenticationSucceeded = true;
        }

        private static void ReadInitialConfig(KerioTlsConnection connection, KerioPhase12Result result)
        {
            connection.SetReceiveTimeout(5000);
            for (int i = 0; i < 8 && result.IpConfig == null; i++)
            {
                KerioProtocol.Frame frame;
                try { frame = connection.Receive(); }
                catch (IOException ex)
                {
                    if (KerioTlsConnection.IsReadTimeout(ex))
                        break;
                    throw;
                }

                result.ControlFrames.Add(KerioCapturedFrame.Create(frame));
                if (frame.Type == (byte)KerioProtocol.MessageType.Error)
                {
                    result.Status = KerioPhase12Status.ConfigRejected;
                    result.Message = "Kerio rejected Q_IPCONFIG.";
                    return;
                }
                if (frame.Type == (byte)KerioProtocol.MessageType.ReplyIpConfig)
                    result.IpConfig = KerioIpConfig.TryParse(frame.Payload, result.ServerProtocolVersion.Value);
                else if (frame.Type == (byte)KerioProtocol.MessageType.Routes)
                {
                    result.Routes = KerioRoutes.TryParse(frame.Payload);
                    Interlocked.Increment(ref result.RoutesFramesReceived);
                }
            }
        }

        private static void RunPersistentForwarding(
            KerioTlsConnection control,
            WintunAdapter adapter,
            KerioUdpSession udp,
            KerioCipherSet cipherSet,
            KerioPhase12Result result,
            string host,
            int port,
            string username,
            string password,
            string fingerprint,
            CancellationToken cancellationToken,
            Action<KerioPhase12Progress> progressCallback)
        {
            object udpSendLock = new object();
            object controlSendLock = new object();
            object errorLock = new object();
            ManualResetEvent stop = new ManualResetEvent(false);
            AutoResetEvent keepAliveReplyEvent = new AutoResetEvent(false);
            AutoResetEvent rekeyReplyEvent = new AutoResetEvent(false);
            KerioCipherSequenceWindows inboundWindows = new KerioCipherSequenceWindows();
            inboundWindows.Reset(cipherSet.PrimarySlot);
            Exception workerError = null;
            uint outboundSequence = 1;

            Thread outbound = new Thread(delegate()
            {
                try
                {
                    while (!stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
                    {
                        byte[] ipPacket;
                        if (!adapter.TryReadPacket(250, out ipPacket))
                            continue;

                        try
                        {
                            Interlocked.Increment(ref result.WintunPacketsRead);
                            if (!KerioUdpDataChannel.IsIpv4(ipPacket))
                            {
                                Interlocked.Increment(ref result.WintunPacketsDropped);
                                continue;
                            }

                            string source = KerioUdpDataChannel.GetIpv4Source(ipPacket);
                            string destination = KerioUdpDataChannel.GetIpv4Destination(ipPacket);
                            if (!string.Equals(source, result.AssignedVpnIp, StringComparison.OrdinalIgnoreCase) ||
                                !IsAllowedOutboundDestination(destination, result))
                            {
                                Interlocked.Increment(ref result.WintunPacketsDropped);
                                continue;
                            }

                            byte protocol = ipPacket.Length > 9 ? ipPacket[9] : (byte)0;
                            if (protocol == 1) Interlocked.Increment(ref result.OutboundIcmpPackets);
                            else if (protocol == 6) Interlocked.Increment(ref result.OutboundTcpPackets);
                            else if (protocol == 17) Interlocked.Increment(ref result.OutboundUdpPackets);
                            else Interlocked.Increment(ref result.OutboundOtherPackets);

                            bool ipRepair;
                            bool icmpRepair;
                            byte[] prepared = KerioUdpDataChannel.PrepareIpv4ForTunnel(ipPacket, out ipRepair, out icmpRepair);
                            try
                            {
                                if (ipRepair) Interlocked.Increment(ref result.Ipv4ChecksumRepairs);
                                if (icmpRepair) Interlocked.Increment(ref result.IcmpChecksumRepairs);

                                uint sequence = outboundSequence++;
                                if (sequence == 0)
                                    sequence = outboundSequence++;

                                byte activeCipherSlot;
                                byte[] activeKey = cipherSet.GetPrimaryKeyReference(out activeCipherSlot);
                                ushort checksum;
                                byte[] datagram = KerioUdpDataChannel.EncryptIpv4(
                                    activeKey,
                                    activeCipherSlot,
                                    prepared,
                                    sequence,
                                    out checksum);
                                try
                                {
                                    lock (udpSendLock)
                                    {
                                        if (udp.Send(datagram) == datagram.Length)
                                        {
                                            Interlocked.Increment(ref result.WintunPacketsForwarded);
                                            AddCipherBytes(result.OutboundCipherBytes, activeCipherSlot, prepared.Length);
                                        }
                                    }
                                    result.LastOutboundSequence = sequence;
                                    result.LastOutboundCipherSlot = activeCipherSlot;
                                }
                                finally { Array.Clear(datagram, 0, datagram.Length); }
                            }
                            finally { Array.Clear(prepared, 0, prepared.Length); }
                        }
                        finally { if (ipPacket != null) Array.Clear(ipPacket, 0, ipPacket.Length); }
                    }
                }
                catch (Exception ex)
                {
                    StoreWorkerError(errorLock, ref workerError, ex);
                    stop.Set();
                }
            });
            outbound.IsBackground = true;
            outbound.Name = "KnightVPN-P12-Wintun-To-Kerio";

            Thread inbound = new Thread(delegate()
            {
                try
                {
                    while (!stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
                    {
                        byte[] datagram;
                        if (!udp.TryReceive(250, out datagram))
                            continue;

                        try
                        {
                            Interlocked.Increment(ref result.UdpDatagramsReceived);
                            if (datagram.Length >= 3 &&
                                datagram[0] == KerioProtocol.Magic &&
                                datagram[1] == KerioUdpDataProtocol.ProtocolId &&
                                datagram[2] == KerioUdpDataProtocol.TypeKeepAlive)
                            {
                                Interlocked.Increment(ref result.UdpKeepAliveReceived);
                                result.LastUdpReceiveUtc = DateTime.UtcNow;
                                continue;
                            }

                            if (datagram.Length < 3 || datagram[2] != KerioUdpDataProtocol.TypeData)
                                continue;

                            Interlocked.Increment(ref result.UdpDataReceived);
                            if (datagram.Length < 4)
                            {
                                Interlocked.Increment(ref result.UdpDecryptFailed);
                                continue;
                            }

                            byte[] inboundKey;
                            byte inboundCipherSlot = datagram[3];
                            if (!cipherSet.TryGetKeyReference(inboundCipherSlot, out inboundKey))
                            {
                                Interlocked.Increment(ref result.UdpUnknownCipherSlotDrop);
                                continue;
                            }

                            KerioDecryptedIpv4Packet decrypted;
                            string error;
                            if (!KerioUdpDataChannel.TryDecryptIpv4(datagram, inboundKey, out decrypted, out error))
                            {
                                Interlocked.Increment(ref result.UdpDecryptFailed);
                                continue;
                            }

                            try
                            {
                                uint inboundHighest;
                                if (!inboundWindows.TryAccept(decrypted.CipherSlot, decrypted.PacketSequence, out inboundHighest))
                                {
                                    Interlocked.Increment(ref result.InboundReplayDropped);
                                    if (result.RekeyValidationAttempted && decrypted.CipherSlot == result.RekeyNewSlot)
                                        Interlocked.Increment(ref result.RekeyNewSlotReplayDropped);
                                    continue;
                                }

                                if (result.RekeyValidationAttempted && decrypted.CipherSlot == result.RekeyNewSlot)
                                {
                                    if (result.RekeyNewSlotFirstRxSequence == 0)
                                        result.RekeyNewSlotFirstRxSequence = decrypted.PacketSequence;
                                    Interlocked.Increment(ref result.RekeyNewSlotAcceptedPackets);
                                }

                                result.LastInboundSequence = inboundHighest;
                                result.LastInboundCipherSlot = decrypted.CipherSlot;
                                AddCipherBytes(result.InboundCipherBytes, decrypted.CipherSlot, decrypted.IpPacket == null ? 0 : decrypted.IpPacket.Length);
                                result.LastUdpReceiveUtc = DateTime.UtcNow;
                                string destination = KerioUdpDataChannel.GetIpv4Destination(decrypted.IpPacket);
                                if (!IsAcceptableInboundDestination(destination, result))
                                {
                                    Interlocked.Increment(ref result.WintunPacketsDropped);
                                    continue;
                                }

                                byte protocol = decrypted.IpPacket.Length > 9 ? decrypted.IpPacket[9] : (byte)0;
                                if (protocol == 1) Interlocked.Increment(ref result.InboundIcmpPackets);
                                else if (protocol == 6) Interlocked.Increment(ref result.InboundTcpPackets);
                                else if (protocol == 17) Interlocked.Increment(ref result.InboundUdpPackets);
                                else Interlocked.Increment(ref result.InboundOtherPackets);

                                adapter.WritePacket(decrypted.IpPacket);
                                Interlocked.Increment(ref result.UdpPacketsInjected);
                            }
                            finally
                            {
                                if (decrypted != null && decrypted.IpPacket != null)
                                    Array.Clear(decrypted.IpPacket, 0, decrypted.IpPacket.Length);
                            }
                        }
                        finally { Array.Clear(datagram, 0, datagram.Length); }
                    }
                }
                catch (Exception ex)
                {
                    StoreWorkerError(errorLock, ref workerError, ex);
                    stop.Set();
                }
            });
            inbound.IsBackground = true;
            inbound.Name = "KnightVPN-P12-Kerio-To-Wintun";

            Thread udpKeepAlive = new Thread(delegate()
            {
                byte[] datagram = KerioUdpDataProtocol.BuildKeepAliveDatagram();
                try
                {
                    while (!stop.WaitOne(UdpKeepAliveMilliseconds) && !cancellationToken.IsCancellationRequested)
                    {
                        lock (udpSendLock)
                        {
                            if (udp.Send(datagram) == datagram.Length)
                            {
                                Interlocked.Increment(ref result.PeriodicUdpKeepAliveSent);
                                result.LastUdpKeepAliveSentUtc = DateTime.UtcNow;
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    StoreWorkerError(errorLock, ref workerError, ex);
                    stop.Set();
                }
                finally { Array.Clear(datagram, 0, datagram.Length); }
            });
            udpKeepAlive.IsBackground = true;
            udpKeepAlive.Name = "KnightVPN-P12-UDP-KeepAlive";

            // Phase 14 Fix 2: use exactly one dedicated blocking TLS reader.
            // This gives immediate visibility of server-side disconnect/ERR
            // notifications (permission revoked or an administrator kicking a
            // VPN client) without the short ReceiveTimeout polling that broke
            // SslStream framing in earlier experiments. SslStream supports one
            // concurrent reader and one concurrent writer, so keepalive/re-key
            // scheduling only writes and waits on events signaled by this reader.
            Thread controlReader = new Thread(delegate()
            {
                try
                {
                    control.SetReceiveTimeout(0); // infinite blocking read
                    result.ControlReaderActive = true;
                    while (!stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
                    {
                        KerioProtocol.Frame frame;
                        try
                        {
                            frame = control.Receive();
                        }
                        catch (EndOfStreamException)
                        {
                            if (!stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
                            {
                                result.ControlConnectionClosed = true;
                                result.ServerDisconnectObserved = true;
                                result.TerminationReason = "Kerio closed the TLS control channel.";
                            }
                            stop.Set();
                            break;
                        }
                        catch (IOException ex)
                        {
                            if (stop.WaitOne(0) || cancellationToken.IsCancellationRequested)
                                break;
                            // A reset/abort from Kerio is a normal server-side
                            // session termination signal, not a local worker bug.
                            result.ControlConnectionClosed = true;
                            result.ServerDisconnectObserved = true;
                            result.TerminationReason = "Kerio TLS control channel ended: " + ex.Message;
                            stop.Set();
                            break;
                        }
                        catch (ObjectDisposedException)
                        {
                            if (!stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
                            {
                                result.ControlConnectionClosed = true;
                                result.ServerDisconnectObserved = true;
                                result.TerminationReason = "Kerio TLS control transport was closed.";
                            }
                            stop.Set();
                            break;
                        }

                        Interlocked.Increment(ref result.ControlReaderFrames);
                        result.ControlFrames.Add(KerioCapturedFrame.Create(frame));
                        ControlFrameOutcome outcome = ProcessControlFrame(
                            control,
                            controlSendLock,
                            cipherSet,
                            result,
                            frame);

                        if (outcome == ControlFrameOutcome.KeepAliveReply)
                            keepAliveReplyEvent.Set();
                        else if (outcome == ControlFrameOutcome.RekeyReply)
                            rekeyReplyEvent.Set();
                        else if (outcome == ControlFrameOutcome.Fatal)
                        {
                            result.ServerDisconnectObserved = true;
                            stop.Set();
                            break;
                        }
                    }
                }
                catch (Exception ex)
                {
                    if (!stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
                    {
                        StoreWorkerError(errorLock, ref workerError, ex);
                        stop.Set();
                    }
                }
                finally
                {
                    result.ControlReaderActive = false;
                }
            });
            controlReader.IsBackground = true;
            controlReader.Name = "KnightVPN-P14-Control-Reader";

            Thread authorizationWatchdog = new Thread(delegate()
            {
                while (!stop.WaitOne(AuthorizationWatchdogIntervalMilliseconds) &&
                       !cancellationToken.IsCancellationRequested)
                {
                    if (result.RekeyInProgress)
                        continue;

                    Interlocked.Increment(ref result.AuthorizationWatchdogChecks);
                    result.LastAuthorizationWatchdogUtc = DateTime.UtcNow;

                    string detail;
                    byte userReply;
                    byte passwordReply;
                    AuthorizationProbeOutcome authorization = ProbeVpnAuthorization(
                        host,
                        port,
                        username,
                        password,
                        fingerprint,
                        out detail,
                        out userReply,
                        out passwordReply);

                    result.AuthorizationWatchdogLastUserReply = userReply;
                    result.AuthorizationWatchdogLastPasswordReply = passwordReply;
                    result.AuthorizationWatchdogLastDetail = detail;

                    if (authorization == AuthorizationProbeOutcome.Allowed)
                    {
                        Interlocked.Increment(ref result.AuthorizationWatchdogAllowed);
                        continue;
                    }

                    if (authorization == AuthorizationProbeOutcome.Denied)
                    {
                        Interlocked.Increment(ref result.AuthorizationWatchdogDenied);
                        result.AuthorizationRevokedObserved = true;
                        result.TerminationReason =
                            "Kerio no longer authorizes this user for VPN login; disconnecting the established tunnel.";
                        stop.Set();
                        break;
                    }

                    // A failed probe caused by a transient network/TLS problem is
                    // not proof that permission was revoked. Leave the established
                    // tunnel alone; the normal TLS/UDP/health watchdogs still
                    // handle real transport failure.
                    Interlocked.Increment(ref result.AuthorizationWatchdogIndeterminate);
                }
            });
            authorizationWatchdog.IsBackground = true;
            authorizationWatchdog.Name = "KnightVPN-P14-Authorization-Watchdog";

            Thread controlScheduler = new Thread(delegate()
            {
                DateTime nextKeepAliveUtc = DateTime.UtcNow.AddMilliseconds(ControlKeepAliveMilliseconds);
                DateTime nextRekeyCheckUtc = DateTime.UtcNow.AddMilliseconds(AutomaticRekeyCheckMilliseconds);
                try
                {
                    while (!stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
                    {
                        DateTime now = DateTime.UtcNow;

                        if (result.AutomaticRekeyEnabled && now >= nextRekeyCheckUtc)
                        {
                            nextRekeyCheckUtc = now.AddMilliseconds(AutomaticRekeyCheckMilliseconds);
                            result.LastAutomaticRekeyCheckUtc = now;
                            Interlocked.Increment(ref result.AutomaticRekeyChecks);

                            byte primarySlot = cipherSet.PrimarySlot;
                            long txBytes = ReadCipherBytes(result.OutboundCipherBytes, primarySlot);
                            long rxBytes = ReadCipherBytes(result.InboundCipherBytes, primarySlot);
                            result.ActiveCipherTxBytes = txBytes;
                            result.ActiveCipherRxBytes = rxBytes;

                            if (!result.RekeyInProgress &&
                                (txBytes >= AutomaticRekeyThresholdBytes || rxBytes >= AutomaticRekeyThresholdBytes))
                            {
                                result.LastRekeyTriggerTxBytes = txBytes;
                                result.LastRekeyTriggerRxBytes = rxBytes;
                                if (!PerformAutomaticRekey(
                                    control,
                                    controlSendLock,
                                    cipherSet,
                                    inboundWindows,
                                    result,
                                    stop,
                                    rekeyReplyEvent,
                                    cancellationToken))
                                {
                                    stop.Set();
                                    break;
                                }
                                continue;
                            }
                        }

                        now = DateTime.UtcNow;
                        if (now >= nextKeepAliveUtc && !result.RekeyInProgress)
                        {
                            nextKeepAliveUtc = now.AddMilliseconds(ControlKeepAliveMilliseconds);
                            if (!SendControlKeepAliveAndWait(
                                control,
                                controlSendLock,
                                result,
                                stop,
                                keepAliveReplyEvent,
                                cancellationToken))
                            {
                                stop.Set();
                                break;
                            }
                            continue;
                        }

                        if (stop.WaitOne(100))
                            break;
                    }
                }
                catch (Exception ex)
                {
                    StoreWorkerError(errorLock, ref workerError, ex);
                    stop.Set();
                }
            });
            controlScheduler.IsBackground = true;
            controlScheduler.Name = "KnightVPN-P14-Control-Scheduler";

            outbound.Start();
            inbound.Start();
            udpKeepAlive.Start();
            controlReader.Start();
            authorizationWatchdog.Start();
            controlScheduler.Start();
            result.ForwardingThreadsStarted = true;

            // Do not tell the UI that the VPN is fully connected until the
            // Kerio ROUTES control frame has been consumed and its routes have
            // actually been applied. This removes the old window where the VPN
            // looked connected but hosts such as ks01 were not routable yet.
            WaitForInitialRoutesReady(
                result,
                stop,
                cancellationToken,
                InitialRouteReadyWaitMilliseconds);

            if (!stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
            {
                result.Status = KerioPhase12Status.Connected;
                result.Message = result.DnsConfigured
                    ? "KnightVPN routed tunnel + Kerio DNS are connected."
                    : "KnightVPN routed tunnel is connected; DNS configuration reported a warning.";
                Report(progressCallback, result, "Connected",
                    "Connected: " + result.AssignedVpnIp + "/" + MaskToPrefix(result.AssignedSubnetMask) +
                    "; Kerio ROUTES applied=" + result.RoutesApplied + ".");

                // Prove the Windows stack is usable immediately, then leave the
                // tunnel online for normal manual traffic until Disconnect.
                Thread.Sleep(250);
                RunHealthPing(result, 3);
                RunDnsTests(result);
                Report(progressCallback, result, "Connected",
                    result.HealthPingSucceeded
                        ? "Connected; health ping OK (" + result.HealthPingRoundTripMilliseconds + " ms)."
                        : "Connected; health ping did not answer, tunnel remains active.");
            }

            Stopwatch statsClock = Stopwatch.StartNew();
            DateTime nextHealthWatchdogUtc = DateTime.UtcNow.AddMilliseconds(HealthWatchdogIntervalMilliseconds);
            while (!stop.WaitOne(100) && !cancellationToken.IsCancellationRequested)
            {
                if (result.RekeyCompleted && !result.PostRekeyHealthPingAttempted)
                {
                    Thread.Sleep(250);
                    RunPostRekeyHealthPing(result, 3);
                    Report(progressCallback, result, "Connected",
                        result.PostRekeyHealthPingSucceeded
                            ? "Re-key validated; post-rekey health ping OK (" + result.PostRekeyHealthRttMilliseconds + " ms)."
                            : "R_KEYCHANGE was accepted, but the post-rekey health ping did not answer.");
                }

                if (DateTime.UtcNow >= nextHealthWatchdogUtc && !result.RekeyInProgress)
                {
                    nextHealthWatchdogUtc = DateTime.UtcNow.AddMilliseconds(HealthWatchdogIntervalMilliseconds);
                    bool watchdogOk = RunHealthWatchdogPing(result);
                    Interlocked.Increment(ref result.HealthWatchdogChecks);
                    if (watchdogOk)
                    {
                        result.HealthWatchdogConsecutiveFailures = 0;
                    }
                    else
                    {
                        result.HealthWatchdogConsecutiveFailures++;
                        Interlocked.Increment(ref result.HealthWatchdogFailures);
                        if (result.HealthWatchdogConsecutiveFailures >= HealthWatchdogFailureLimit)
                        {
                            result.Status = KerioPhase12Status.HealthCheckFailed;
                            result.TerminationReason = "VPN health watchdog failed " + HealthWatchdogFailureLimit + " consecutive checks; reconnect is required.";
                            Interlocked.Increment(ref result.HealthWatchdogReconnects);
                            stop.Set();
                            break;
                        }
                    }
                }

                if (statsClock.ElapsedMilliseconds >= 1000)
                {
                    result.ConnectedSeconds = (long)(DateTime.UtcNow - result.ConnectedUtc).TotalSeconds;
                    Report(progressCallback, result, "Connected", null);
                    statsClock.Restart();
                }
            }

            if (cancellationToken.IsCancellationRequested)
            {
                result.Status = KerioPhase12Status.Disconnecting;
                result.TerminationReason = "User requested disconnect.";
            }
            else if (workerError != null)
            {
                result.Status = KerioPhase12Status.WorkerError;
                result.TerminationReason = workerError.GetType().Name + ": " + workerError.Message;
            }
            else if (result.AuthorizationRevokedObserved)
            {
                result.Status = KerioPhase12Status.AuthenticationFailed;
            }
            else if (result.RekeyFailed || result.ServerInitiatedRekeyObserved)
            {
                result.Status = KerioPhase12Status.RekeyRequired;
            }
            else if (result.ControlConnectionClosed)
            {
                result.Status = KerioPhase12Status.ControlConnectionClosed;
            }

            stop.Set();
            // Wake a blocking SslStream.Read during local Disconnect/shutdown.
            control.InterruptReceive();
            keepAliveReplyEvent.Set();
            rekeyReplyEvent.Set();
            JoinQuiet(outbound, 2000);
            JoinQuiet(inbound, 2000);
            JoinQuiet(udpKeepAlive, 2000);
            JoinQuiet(authorizationWatchdog, 1500);
            JoinQuiet(controlScheduler, 3000);
            JoinQuiet(controlReader, 3000);
            keepAliveReplyEvent.Dispose();
            rekeyReplyEvent.Dispose();
            stop.Dispose();
            result.ConnectedSeconds = (long)(DateTime.UtcNow - result.ConnectedUtc).TotalSeconds;
            try
            {
                byte finalSlot = cipherSet.PrimarySlot;
                result.ActiveCipherTxBytes = ReadCipherBytes(result.OutboundCipherBytes, finalSlot);
                result.ActiveCipherRxBytes = ReadCipherBytes(result.InboundCipherBytes, finalSlot);
            }
            catch (ObjectDisposedException) { }
        }

        private static void CaptureInitialControlFramesAfterUdpRegistration(
            KerioTlsConnection control,
            KerioPhase12Result result,
            int maxWaitMilliseconds)
        {
            Stopwatch wait = Stopwatch.StartNew();
            while (wait.ElapsedMilliseconds < maxWaitMilliseconds &&
                   Interlocked.CompareExchange(ref result.RoutesFramesReceived, 0, 0) == 0)
            {
                // Use one long bounded read window rather than many 50-200 ms
                // timeouts. The live Kerio server has been delivering ROUTES in
                // roughly 50-70 ms, so this captures it immediately without the
                // SslStream timeout churn that caused false frame desynchronization.
                int remaining = maxWaitMilliseconds - (int)wait.ElapsedMilliseconds;
                if (remaining < 250) remaining = 250;
                control.SetReceiveTimeout(remaining);

                KerioProtocol.Frame frame;
                try { frame = control.Receive(); }
                catch (EndOfStreamException)
                {
                    result.ControlConnectionClosed = true;
                    result.TerminationReason = "Kerio closed the TLS control channel while initial ROUTES were being synchronized.";
                    break;
                }
                catch (IOException ex)
                {
                    if (KerioTlsConnection.IsReadTimeout(ex))
                        break;
                    throw;
                }

                result.LastControlReceiveUtc = DateTime.UtcNow;
                result.ControlFrames.Add(KerioCapturedFrame.Create(frame));

                if (frame.Type == (byte)KerioProtocol.MessageType.Routes)
                {
                    result.Routes = KerioRoutes.TryParse(frame.Payload);
                    Interlocked.Increment(ref result.RoutesFramesReceived);
                    continue;
                }

                if (frame.Type == (byte)KerioProtocol.MessageType.QueryKeepAlive)
                {
                    byte[] replyPayload = frame.Payload == null || frame.Payload.Length == 0
                        ? new byte[] { 0 }
                        : (byte[])frame.Payload.Clone();
                    try { control.Send((byte)KerioProtocol.MessageType.ReplyKeepAlive, replyPayload); }
                    finally { Array.Clear(replyPayload, 0, replyPayload.Length); }
                    Interlocked.Increment(ref result.ControlKeepAliveRepliesSent);
                    continue;
                }

                if (frame.Type == (byte)KerioProtocol.MessageType.Error)
                {
                    result.ServerErrorObserved = true;
                    result.ServerDisconnectObserved = true;
                    result.ControlConnectionClosed = true;
                    result.ServerErrorPayloadHex = KerioProtocol.ToHex(frame.Payload);
                    result.ServerErrorText = TryDecodeControlText(frame.Payload);
                    result.TerminationReason = "Kerio returned ERR while initial ROUTES were being synchronized.";
                    break;
                }

                Interlocked.Increment(ref result.OtherControlFramesReceived);
            }

            result.InitialRoutesCaptureMilliseconds = (int)wait.ElapsedMilliseconds;
            result.InitialRoutesCapturedBeforeAdapter =
                Interlocked.CompareExchange(ref result.RoutesFramesReceived, 0, 0) > 0 &&
                result.Routes != null && result.Routes.IsValid;
        }

        private static bool PollControlChannelOnce(
            KerioTlsConnection control,
            object controlSendLock,
            KerioCipherSet cipherSet,
            KerioPhase12Result result,
            int timeoutMilliseconds)
        {
            control.SetReceiveTimeout(timeoutMilliseconds);
            KerioProtocol.Frame frame;
            try { frame = control.Receive(); }
            catch (EndOfStreamException)
            {
                result.ControlConnectionClosed = true;
                result.TerminationReason = "Kerio closed the TLS control channel.";
                return false;
            }
            catch (IOException ex)
            {
                if (KerioTlsConnection.IsReadTimeout(ex))
                    return true;
                throw;
            }

            ControlFrameOutcome outcome = ProcessControlFrame(
                control,
                controlSendLock,
                cipherSet,
                result,
                frame);
            return outcome != ControlFrameOutcome.Fatal;
        }

        private static void WaitForInitialRoutesReady(
            KerioPhase12Result result,
            ManualResetEvent stop,
            CancellationToken cancellationToken,
            int timeoutMilliseconds)
        {
            Stopwatch wait = Stopwatch.StartNew();
            bool ready = false;
            while (wait.ElapsedMilliseconds < timeoutMilliseconds &&
                   !stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
            {
                lock (result.RouteSync)
                {
                    if (result.Routes != null && result.Routes.IsValid)
                    {
                        int processed = result.RoutesApplied + result.RoutesSkipped + result.RouteApplyFailed;
                        if (result.Routes.DeclaredCount == 0 || processed >= result.Routes.DeclaredCount)
                        {
                            ready = true;
                            break;
                        }
                    }
                }
                Thread.Sleep(25);
            }

            result.InitialRoutesReadyWaitMilliseconds = (int)wait.ElapsedMilliseconds;
            result.InitialRoutesReadyBeforeConnected = ready;
        }

        private static bool PerformAutomaticRekey(
            KerioTlsConnection control,
            object controlSendLock,
            KerioCipherSet cipherSet,
            KerioCipherSequenceWindows inboundWindows,
            KerioPhase12Result result,
            ManualResetEvent stop,
            AutoResetEvent rekeyReplyEvent,
            CancellationToken cancellationToken)
        {
            result.RekeyValidationAttempted = true;
            result.RekeyOldSlot = cipherSet.PrimarySlot;
            result.RekeyNewSlot = cipherSet.GetAlternateSlot();
            result.RekeyCompleted = false;
            result.RekeyFailed = false;
            result.RekeyFailureReason = string.Empty;
            result.PostRekeyHealthPingAttempted = false;
            result.PostRekeyHealthPingSucceeded = false;
            result.PostRekeyHealthStatus = string.Empty;
            result.PostRekeyHealthRttMilliseconds = null;
            result.RekeyNewSlotFirstRxSequence = 0;
            Interlocked.Exchange(ref result.RekeyNewSlotAcceptedPackets, 0);
            Interlocked.Exchange(ref result.RekeyNewSlotReplayDropped, 0);

            int replyCountBefore = Volatile.Read(ref result.RekeyReplyReceived);
            using (KerioKeyChangeRequest rekey = KerioKeyChangeRequest.Create(result.RekeyNewSlot))
            {
                byte[] newKey = null;
                try
                {
                    newKey = rekey.GetAesKeyCopy();
                    cipherSet.AddSecondary(result.RekeyNewSlot, newKey);
                    inboundWindows.Reset(result.RekeyNewSlot);
                    ResetCipherBytes(result.OutboundCipherBytes, result.RekeyNewSlot);
                    ResetCipherBytes(result.InboundCipherBytes, result.RekeyNewSlot);
                    result.RekeyReplayWindowReset = true;
                    result.RekeyRequestSafeDescription = rekey.GetSafeDescription();
                    result.RekeyInProgress = true;
                    result.RekeySentUtc = DateTime.UtcNow;
                    lock (controlSendLock)
                        control.Send((byte)KerioProtocol.MessageType.QueryKeyChange, rekey.GetPayloadForSend());
                    Interlocked.Increment(ref result.RekeyQuerySent);
                    Interlocked.Increment(ref result.AutomaticRekeyTriggered);
                }
                finally
                {
                    if (newKey != null) Array.Clear(newKey, 0, newKey.Length);
                }
            }

            Stopwatch wait = Stopwatch.StartNew();
            WaitHandle[] handles = new WaitHandle[] { rekeyReplyEvent, stop, cancellationToken.WaitHandle };
            while (wait.ElapsedMilliseconds < 8000)
            {
                if (Volatile.Read(ref result.RekeyReplyReceived) > replyCountBefore && result.RekeyCompleted)
                    return true;
                if (result.RekeyFailed || result.ServerErrorObserved || result.ControlConnectionClosed)
                    return false;
                if (stop.WaitOne(0) || cancellationToken.IsCancellationRequested)
                    return false;

                int remaining = 8000 - (int)wait.ElapsedMilliseconds;
                int slice = remaining > 500 ? 500 : remaining;
                if (slice < 1) slice = 1;
                int signaled = WaitHandle.WaitAny(handles, slice);
                if (signaled == 1 || signaled == 2)
                    return false;
            }

            if (!stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
            {
                result.RekeyFailed = true;
                result.RekeyFailureReason = "R_KEYCHANGE was not received within the automatic re-key window.";
                result.TerminationReason = result.RekeyFailureReason;
            }
            return false;
        }

        private static bool SendControlKeepAliveAndWait(
            KerioTlsConnection control,
            object controlSendLock,
            KerioPhase12Result result,
            ManualResetEvent stop,
            AutoResetEvent keepAliveReplyEvent,
            CancellationToken cancellationToken)
        {
            int repliesBefore = Volatile.Read(ref result.ControlKeepAliveReceived);
            byte[] payload = new byte[] { 0 };
            try
            {
                lock (controlSendLock)
                    control.Send((byte)KerioProtocol.MessageType.QueryKeepAlive, payload);
            }
            finally { Array.Clear(payload, 0, payload.Length); }
            Interlocked.Increment(ref result.ControlKeepAliveSent);

            Stopwatch wait = Stopwatch.StartNew();
            WaitHandle[] handles = new WaitHandle[] { keepAliveReplyEvent, stop, cancellationToken.WaitHandle };
            while (wait.ElapsedMilliseconds < ControlKeepAliveReplyTimeoutMilliseconds)
            {
                if (Volatile.Read(ref result.ControlKeepAliveReceived) > repliesBefore)
                    return true;
                if (result.ServerErrorObserved || result.ControlConnectionClosed)
                    return false;
                if (stop.WaitOne(0) || cancellationToken.IsCancellationRequested)
                    return false;

                int remaining = ControlKeepAliveReplyTimeoutMilliseconds - (int)wait.ElapsedMilliseconds;
                int slice = remaining > 500 ? 500 : remaining;
                if (slice < 1) slice = 1;
                int signaled = WaitHandle.WaitAny(handles, slice);
                if (signaled == 1 || signaled == 2)
                    return false;
            }

            if (!cancellationToken.IsCancellationRequested && !stop.WaitOne(0))
                return RegisterControlKeepAliveMiss(result);
            return true;
        }

        private static bool RegisterControlKeepAliveMiss(KerioPhase12Result result)
        {
            Interlocked.Increment(ref result.ControlKeepAliveMissed);
            int consecutive = Interlocked.Increment(ref result.ControlKeepAliveConsecutiveMisses);
            UpdateMaximum(ref result.ControlKeepAliveMaxConsecutiveMisses, consecutive);
            result.LastControlKeepAliveMissUtc = DateTime.UtcNow;

            // A single missing R_KEEPALIVE is not enough to tear down a tunnel.
            // The data-plane watchdog continues to verify the real VPN path and
            // later control traffic can prove that TLS is still alive. This also
            // avoids reconnecting because of a transient scheduling/network delay.
            if (consecutive < ControlKeepAliveFailureLimit)
                return true;

            result.TerminationReason = "Kerio TLS keepalive missed " +
                ControlKeepAliveFailureLimit + " consecutive replies; reconnect is required.";
            result.ControlConnectionClosed = true;
            return false;
        }

        private static void UpdateMaximum(ref int destination, int candidate)
        {
            while (true)
            {
                int current = destination;
                if (candidate <= current)
                    return;
                if (Interlocked.CompareExchange(ref destination, candidate, current) == current)
                    return;
            }
        }

        private static void AddCipherBytes(long[] counters, byte slot, int count)
        {
            if (counters == null || count <= 0 || slot >= counters.Length)
                return;
            Interlocked.Add(ref counters[slot], count);
        }

        private static long ReadCipherBytes(long[] counters, byte slot)
        {
            if (counters == null || slot >= counters.Length)
                return 0;
            return Interlocked.Read(ref counters[slot]);
        }

        private static void ResetCipherBytes(long[] counters, byte slot)
        {
            if (counters == null || slot >= counters.Length)
                return;
            Interlocked.Exchange(ref counters[slot], 0L);
        }

        private enum AuthorizationProbeOutcome
        {
            Allowed = 0,
            Denied = 1,
            Indeterminate = 2
        }

        private static AuthorizationProbeOutcome ProbeVpnAuthorization(
            string host,
            int port,
            string username,
            string password,
            string fingerprint,
            out string detail,
            out byte usernameReplyType,
            out byte passwordReplyType)
        {
            detail = string.Empty;
            usernameReplyType = 0;
            passwordReplyType = 0;

            try
            {
                using (KerioTlsConnection probe = KerioTlsConnection.Connect(
                    host,
                    port,
                    fingerprint,
                    false,
                    AuthorizationProbeTimeoutMilliseconds,
                    1))
                {
                    probe.SetReceiveTimeout(AuthorizationProbeTimeoutMilliseconds);

                    probe.SendVersion(KerioProtocol.ClientProtocolVersion);
                    KerioProtocol.Frame version = probe.Receive();
                    if (version.Type != (byte)KerioProtocol.MessageType.Version ||
                        version.Payload == null ||
                        version.Payload.Length != 1 ||
                        version.Payload[0] != KerioProtocol.ClientProtocolVersion)
                    {
                        detail = "Unexpected VERSION response during authorization probe.";
                        return AuthorizationProbeOutcome.Indeterminate;
                    }

                    probe.Send(
                        (byte)KerioProtocol.MessageType.Username,
                        KerioProtocol.EncodeNullTerminatedUtf8(username));
                    KerioProtocol.Frame usernameResponse = probe.Receive();
                    usernameReplyType = usernameResponse.Type;
                    if (usernameResponse.Type == (byte)KerioProtocol.MessageType.Error)
                    {
                        detail = "Kerio rejected USERNAME during authorization probe.";
                        return AuthorizationProbeOutcome.Denied;
                    }
                    if (usernameResponse.Type != (byte)KerioProtocol.MessageType.Ok)
                    {
                        detail = "Unexpected USERNAME response during authorization probe: 0x" +
                            usernameResponse.Type.ToString("X2") + ".";
                        return AuthorizationProbeOutcome.Indeterminate;
                    }

                    probe.Send(
                        (byte)KerioProtocol.MessageType.Password,
                        KerioProtocol.EncodeNullTerminatedUtf8(password));
                    KerioProtocol.Frame passwordResponse = probe.Receive();
                    passwordReplyType = passwordResponse.Type;
                    if (passwordResponse.Type == (byte)KerioProtocol.MessageType.Error)
                    {
                        detail = "Kerio rejected PASSWORD during authorization probe.";
                        return AuthorizationProbeOutcome.Denied;
                    }
                    if (passwordResponse.Type != (byte)KerioProtocol.MessageType.Ok)
                    {
                        detail = "Unexpected PASSWORD response during authorization probe: 0x" +
                            passwordResponse.Type.ToString("X2") + ".";
                        return AuthorizationProbeOutcome.Indeterminate;
                    }

                    detail = "VPN login permission is still accepted by Kerio.";
                    return AuthorizationProbeOutcome.Allowed;
                }
            }
            catch (Exception ex)
            {
                detail = ex.GetType().Name + ": " + ex.Message;
                return AuthorizationProbeOutcome.Indeterminate;
            }
        }

        private enum ControlFrameOutcome
        {
            None = 0,
            KeepAliveReply = 1,
            RekeyReply = 2,
            Fatal = 3
        }

        private static ControlFrameOutcome ProcessControlFrame(
            KerioTlsConnection control,
            object controlSendLock,
            KerioCipherSet cipherSet,
            KerioPhase12Result result,
            KerioProtocol.Frame frame)
        {
            result.LastControlReceiveUtc = DateTime.UtcNow;

            if (frame.Type == (byte)KerioProtocol.MessageType.ReplyKeepAlive)
            {
                Interlocked.Increment(ref result.ControlKeepAliveReceived);
                int priorMisses = Interlocked.Exchange(ref result.ControlKeepAliveConsecutiveMisses, 0);
                if (priorMisses > 0)
                    Interlocked.Increment(ref result.ControlKeepAliveRecoveredAfterMiss);
                result.LastControlKeepAliveReplyUtc = DateTime.UtcNow;
                return ControlFrameOutcome.KeepAliveReply;
            }

            if (frame.Type == (byte)KerioProtocol.MessageType.QueryKeepAlive)
            {
                byte[] replyPayload = frame.Payload == null || frame.Payload.Length == 0
                    ? new byte[] { 0 }
                    : (byte[])frame.Payload.Clone();
                try
                {
                    lock (controlSendLock)
                        control.Send((byte)KerioProtocol.MessageType.ReplyKeepAlive, replyPayload);
                }
                finally { Array.Clear(replyPayload, 0, replyPayload.Length); }
                Interlocked.Increment(ref result.ControlKeepAliveRepliesSent);
                return ControlFrameOutcome.None;
            }

            if (frame.Type == (byte)KerioProtocol.MessageType.Routes)
            {
                result.Routes = KerioRoutes.TryParse(frame.Payload);
                Interlocked.Increment(ref result.RoutesFramesReceived);
                ApplyLatestRoutes(result);
                return ControlFrameOutcome.None;
            }

            if (frame.Type == (byte)KerioProtocol.MessageType.ReplyKeyChange)
            {
                result.RekeyObserved = true;
                Interlocked.Increment(ref result.RekeyReplyReceived);
                result.RekeyReplyPayloadLength = frame.Payload == null ? 0 : frame.Payload.Length;

                if (!result.RekeyInProgress)
                {
                    result.RekeyFailed = true;
                    result.RekeyFailureReason = "Unexpected R_KEYCHANGE arrived without a local Q_KEYCHANGE.";
                    result.TerminationReason = result.RekeyFailureReason;
                    return ControlFrameOutcome.Fatal;
                }

                cipherSet.Promote(result.RekeyNewSlot);
                result.CipherSlot = result.RekeyNewSlot;
                result.RekeyInProgress = false;
                result.RekeyCompleted = true;
                result.RekeyCompletedUtc = DateTime.UtcNow;
                result.LastAutomaticRekeyCompletedUtc = result.RekeyCompletedUtc;
                Interlocked.Increment(ref result.AutomaticRekeyCompleted);
                result.ActiveCipherTxBytes = ReadCipherBytes(result.OutboundCipherBytes, result.RekeyNewSlot);
                result.ActiveCipherRxBytes = ReadCipherBytes(result.InboundCipherBytes, result.RekeyNewSlot);
                return ControlFrameOutcome.RekeyReply;
            }

            if (frame.Type == (byte)KerioProtocol.MessageType.QueryKeyChange)
            {
                result.RekeyObserved = true;
                result.ServerInitiatedRekeyObserved = true;
                result.RekeyFailed = true;
                result.RekeyFailureReason = "Server-initiated Q_KEYCHANGE is not implemented in Phase 12.";
                result.TerminationReason = result.RekeyFailureReason;
                return ControlFrameOutcome.Fatal;
            }

            if (frame.Type == (byte)KerioProtocol.MessageType.Error)
            {
                result.ServerErrorObserved = true;
                result.ServerDisconnectObserved = true;
                result.ControlConnectionClosed = true;
                result.ServerErrorPayloadHex = KerioProtocol.ToHex(frame.Payload);
                result.ServerErrorText = TryDecodeControlText(frame.Payload);
                result.TerminationReason = string.IsNullOrWhiteSpace(result.ServerErrorText)
                    ? "Kerio returned an ERR control frame."
                    : "Kerio returned an ERR control frame: " + result.ServerErrorText;
                if (result.RekeyInProgress)
                {
                    result.RekeyFailed = true;
                    result.RekeyFailureReason = "Kerio returned ERR while Q_KEYCHANGE was pending.";
                }
                return ControlFrameOutcome.Fatal;
            }

            Interlocked.Increment(ref result.OtherControlFramesReceived);
            return ControlFrameOutcome.None;
        }


        private static string TryDecodeControlText(byte[] payload)
        {
            if (payload == null || payload.Length == 0) return string.Empty;
            try
            {
                int length = payload.Length;
                while (length > 0 && payload[length - 1] == 0) length--;
                if (length == 0) return string.Empty;
                string text = System.Text.Encoding.UTF8.GetString(payload, 0, length).Trim();
                for (int i = 0; i < text.Length; i++)
                {
                    char c = text[i];
                    if (char.IsControl(c) && c != '\r' && c != '\n' && c != '\t')
                        return string.Empty;
                }
                return text;
            }
            catch { return string.Empty; }
        }

        private static KerioUdpSecretHandshakeResult RegisterUdpSecret(
            KerioTlsConnection controlConnection,
            KerioUdpSession udp,
            byte[] secret,
            int maxAttempts,
            KerioPhase12Result owner)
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
                    result.LastDatagramBytesSent = udp.Send(datagram);
                    result.DatagramsSent++;

                    Stopwatch wait = Stopwatch.StartNew();
                    while (wait.ElapsedMilliseconds < KerioUdpSecretHandshake.OfficialRetryIntervalMilliseconds &&
                           !result.SecretReceived && !result.ServerRejected)
                    {
                        int remaining = KerioUdpSecretHandshake.OfficialRetryIntervalMilliseconds - (int)wait.ElapsedMilliseconds;
                        if (remaining < 200) remaining = 200;
                        controlConnection.SetReceiveTimeout(remaining);
                        KerioProtocol.Frame frame;
                        try { frame = controlConnection.Receive(); }
                        catch (IOException ex)
                        {
                            if (KerioTlsConnection.IsReadTimeout(ex)) break;
                            throw;
                        }

                        KerioCapturedFrame captured = KerioCapturedFrame.Create(frame);
                        result.ControlFrames.Add(captured);
                        if (owner != null)
                        {
                            owner.ControlFrames.Add(captured);
                            if (frame.Type == (byte)KerioProtocol.MessageType.Routes)
                            {
                                owner.Routes = KerioRoutes.TryParse(frame.Payload);
                                Interlocked.Increment(ref owner.RoutesFramesReceived);
                            }
                        }
                        if (frame.Type == (byte)KerioProtocol.MessageType.SecretReceived)
                        {
                            result.SecretReceived = true;
                            result.SecretReceivedPayloadLength = frame.Payload == null ? 0 : frame.Payload.Length;
                        }
                        else if (frame.Type == (byte)KerioProtocol.MessageType.Error)
                        {
                            result.ServerRejected = true;
                            result.ErrorPayloadHex = KerioProtocol.ToHex(frame.Payload);
                        }
                    }
                }
            }
            finally { Array.Clear(datagram, 0, datagram.Length); }
            return result;
        }

        private static string ResolveHealthTarget(KerioPhase12Result result, string requestedTarget, out bool autoSelected)
        {
            if (string.IsNullOrWhiteSpace(requestedTarget))
                return KerioEncryptedProbe.ResolveTarget(
                    result.AssignedVpnIp,
                    result.AssignedSubnetMask,
                    string.Empty,
                    out autoSelected);

            IPAddress target;
            if (!IPAddress.TryParse(requestedTarget.Trim(), out target) || target.AddressFamily != AddressFamily.InterNetwork)
                throw new ArgumentException("Health target must be a valid IPv4 address.", "requestedHealthTarget");

            string value = target.ToString();
            if (!IsAllowedOutboundDestination(value, result))
                throw new InvalidOperationException("Health target is not inside the assigned VPN subnet or an applied Kerio ROUTES network.");

            autoSelected = false;
            return value;
        }

        private static bool IsAllowedOutboundDestination(string destination, KerioPhase12Result result)
        {
            if (KerioUdpDataChannel.IsAddressInSubnet(destination, result.VpnSubnet, result.AssignedSubnetMask))
                return true;
            lock (result.RouteSync)
                return WindowsKerioRouteManager.ContainsDestination(result.AppliedRoutes, destination);
        }

        private static void ApplyLatestRoutes(KerioPhase12Result result)
        {
            if (result == null || result.AdapterInterfaceIndex <= 0 || result.Routes == null || !result.Routes.IsValid)
                return;

            lock (result.RouteSync)
            {
                WindowsKerioRouteManager.Remove(AdapterName, result.AppliedRoutes);
                result.AppliedRoutes.Clear();
                List<KerioAppliedRoute> routes = WindowsKerioRouteManager.Apply(
                    AdapterName,
                    result.AdapterInterfaceIndex,
                    result.Routes,
                    result.AssignedVpnIp,
                    result.AssignedSubnetMask,
                    result.TcpRemoteAddress);
                for (int i = 0; i < routes.Count; i++)
                    result.AppliedRoutes.Add(routes[i]);

                result.RoutesApplied = 0;
                result.RoutesSkipped = 0;
                result.RouteApplyFailed = 0;
                for (int i = 0; i < result.AppliedRoutes.Count; i++)
                {
                    KerioAppliedRoute route = result.AppliedRoutes[i];
                    if (route.Applied) result.RoutesApplied++;
                    else if (route.Skipped) result.RoutesSkipped++;
                    else result.RouteApplyFailed++;
                }
            }
        }

        private static bool IsAcceptableInboundDestination(string destination, KerioPhase12Result result)
        {
            if (string.Equals(destination, result.AssignedVpnIp, StringComparison.OrdinalIgnoreCase))
                return true;
            if (string.Equals(destination, "255.255.255.255", StringComparison.OrdinalIgnoreCase))
                return true;

            IPAddress ip;
            if (!IPAddress.TryParse(destination, out ip) || ip.AddressFamily != AddressFamily.InterNetwork)
                return false;
            byte[] b = ip.GetAddressBytes();
            if (b[0] >= 224 && b[0] <= 239)
                return true;

            string broadcast = GetBroadcastAddress(result.VpnSubnet, result.AssignedSubnetMask);
            return string.Equals(destination, broadcast, StringComparison.OrdinalIgnoreCase);
        }

        private static void RunDnsTests(KerioPhase12Result result)
        {
            if (result == null || result.DnsConfiguration == null ||
                !result.DnsConfiguration.DnsServersConfigured ||
                string.IsNullOrWhiteSpace(result.DnsTestNameRequested))
                return;

            string dnsServer = !string.IsNullOrWhiteSpace(result.DnsConfiguration.EffectiveDns1)
                ? result.DnsConfiguration.EffectiveDns1
                : result.DnsConfiguration.EffectiveDns2;
            string directName = KerioDnsTester.ExpandWithSuffix(
                result.DnsTestNameRequested,
                result.DnsConfiguration.DnsSuffix);

            result.DirectDnsQuery = KerioDnsTester.QueryA(dnsServer, directName, 5000);
            result.SystemDnsQuery = KerioDnsTester.ResolveWithWindows(result.DnsTestNameRequested, 7000);
        }

        private static void RunPostRekeyHealthPing(KerioPhase12Result result, int attempts)
        {
            result.PostRekeyHealthPingAttempted = true;
            try
            {
                using (Ping ping = new Ping())
                {
                    byte[] payload = new byte[16];
                    for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(0xB0 + i);
                    try
                    {
                        for (int attempt = 1; attempt <= attempts; attempt++)
                        {
                            result.PostRekeyHealthPingAttempts = attempt;
                            PingReply reply = ping.Send(result.HealthTarget, 2200, payload, new PingOptions(64, true));
                            if (reply != null)
                            {
                                result.PostRekeyHealthStatus = reply.Status.ToString();
                                result.PostRekeyHealthRttMilliseconds = reply.RoundtripTime;
                                result.PostRekeyHealthPingSucceeded = reply.Status == IPStatus.Success;
                            }
                            if (result.PostRekeyHealthPingSucceeded) break;
                            Thread.Sleep(450);
                        }
                    }
                    finally { Array.Clear(payload, 0, payload.Length); }
                }
            }
            catch (Exception ex)
            {
                result.PostRekeyHealthStatus = ex.GetType().Name + ": " + ex.Message;
            }
        }

        private static bool RunHealthWatchdogPing(KerioPhase12Result result)
        {
            try
            {
                using (Ping ping = new Ping())
                {
                    byte[] payload = new byte[8];
                    try
                    {
                        PingReply reply = ping.Send(result.HealthTarget, 1500, payload, new PingOptions(64, true));
                        if (reply != null)
                        {
                            result.HealthWatchdogLastStatus = reply.Status.ToString();
                            result.HealthWatchdogLastRttMilliseconds = reply.RoundtripTime;
                            return reply.Status == IPStatus.Success;
                        }
                        result.HealthWatchdogLastStatus = "NoReply";
                        result.HealthWatchdogLastRttMilliseconds = null;
                        return false;
                    }
                    finally { Array.Clear(payload, 0, payload.Length); }
                }
            }
            catch (Exception ex)
            {
                result.HealthWatchdogLastStatus = ex.GetType().Name + ": " + ex.Message;
                result.HealthWatchdogLastRttMilliseconds = null;
                return false;
            }
        }

        private static void RunHealthPing(KerioPhase12Result result, int attempts)
        {
            result.HealthPingAttempted = true;
            try
            {
                using (Ping ping = new Ping())
                {
                    byte[] payload = new byte[16];
                    for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(0xA0 + i);
                    try
                    {
                        for (int attempt = 1; attempt <= attempts; attempt++)
                        {
                            result.HealthPingAttempts = attempt;
                            PingReply reply = ping.Send(result.HealthTarget, 2200, payload, new PingOptions(64, true));
                            if (reply != null)
                            {
                                result.HealthPingStatus = reply.Status.ToString();
                                result.HealthPingAddress = reply.Address == null ? string.Empty : reply.Address.ToString();
                                result.HealthPingRoundTripMilliseconds = reply.RoundtripTime;
                                result.HealthPingSucceeded = reply.Status == IPStatus.Success;
                            }
                            if (result.HealthPingSucceeded) break;
                            Thread.Sleep(450);
                        }
                    }
                    finally { Array.Clear(payload, 0, payload.Length); }
                }
            }
            catch (Exception ex)
            {
                result.HealthPingStatus = ex.GetType().Name + ": " + ex.Message;
            }
        }

        private static string GetNetworkAddress(string address, string mask)
        {
            byte[] ip = IPAddress.Parse(address).GetAddressBytes();
            byte[] m = IPAddress.Parse(mask).GetAddressBytes();
            byte[] n = new byte[4];
            for (int i = 0; i < 4; i++) n[i] = (byte)(ip[i] & m[i]);
            return new IPAddress(n).ToString();
        }

        private static string GetBroadcastAddress(string network, string mask)
        {
            byte[] n = IPAddress.Parse(network).GetAddressBytes();
            byte[] m = IPAddress.Parse(mask).GetAddressBytes();
            byte[] b = new byte[4];
            for (int i = 0; i < 4; i++) b[i] = (byte)(n[i] | (byte)~m[i]);
            return new IPAddress(b).ToString();
        }

        private static int MaskToPrefix(string mask)
        {
            byte[] bytes = IPAddress.Parse(mask).GetAddressBytes();
            int prefix = 0;
            for (int i = 0; i < bytes.Length; i++)
            {
                byte value = bytes[i];
                for (int bit = 7; bit >= 0; bit--)
                    if ((value & (1 << bit)) != 0) prefix++;
            }
            return prefix;
        }

        private static void Report(
            Action<KerioPhase12Progress> callback,
            KerioPhase12Result result,
            string state,
            string message)
        {
            if (callback == null) return;
            callback(new KerioPhase12Progress
            {
                State = state,
                Message = message,
                AssignedVpnIp = result.AssignedVpnIp,
                VpnSubnet = result.VpnSubnet,
                ConnectedSeconds = result.ConnectedSeconds,
                WintunPacketsForwarded = result.WintunPacketsForwarded,
                UdpPacketsInjected = result.UdpPacketsInjected,
                UdpDecryptFailed = result.UdpDecryptFailed,
                PeriodicUdpKeepAliveSent = result.PeriodicUdpKeepAliveSent,
                ControlKeepAliveSent = result.ControlKeepAliveSent,
                ControlKeepAliveReceived = result.ControlKeepAliveReceived,
                ControlKeepAliveMissed = result.ControlKeepAliveMissed,
                ControlKeepAliveConsecutiveMisses = result.ControlKeepAliveConsecutiveMisses,
                RoutesApplied = result.RoutesApplied,
                RoutesSkipped = result.RoutesSkipped,
                RouteApplyFailed = result.RouteApplyFailed,
                DnsConfigured = result.DnsConfigured,
                EffectiveDns1 = result.DnsConfiguration == null ? string.Empty : result.DnsConfiguration.EffectiveDns1,
                DnsDirectTestSucceeded = result.DirectDnsQuery != null && result.DirectDnsQuery.Succeeded,
                DnsSystemTestSucceeded = result.SystemDnsQuery != null && result.SystemDnsQuery.Succeeded,
                RekeyValidationRequested = result.RekeyValidationRequested,
                RekeyCompleted = result.RekeyCompleted,
                RekeyFailed = result.RekeyFailed,
                ActiveCipherSlot = result.CipherSlot,
                PostRekeyHealthPingSucceeded = result.PostRekeyHealthPingSucceeded,
                UdpUnknownCipherSlotDrop = result.UdpUnknownCipherSlotDrop,
                AutomaticRekeyEnabled = result.AutomaticRekeyEnabled,
                AutomaticRekeyChecks = result.AutomaticRekeyChecks,
                AutomaticRekeyTriggered = result.AutomaticRekeyTriggered,
                AutomaticRekeyCompleted = result.AutomaticRekeyCompleted,
                ActiveCipherTxBytes = ReadCipherBytes(result.OutboundCipherBytes, result.CipherSlot),
                ActiveCipherRxBytes = ReadCipherBytes(result.InboundCipherBytes, result.CipherSlot)
            });
        }

        private static void StoreWorkerError(object sync, ref Exception destination, Exception ex)
        {
            lock (sync)
            {
                if (destination == null)
                    destination = ex;
            }
        }

        private static void JoinQuiet(Thread thread, int timeoutMilliseconds)
        {
            if (thread == null || !thread.IsAlive) return;
            try { thread.Join(timeoutMilliseconds); }
            catch { }
        }

        private static void FillCertificate(KerioPhase12Result result, X509Certificate2 certificate)
        {
            CertificateFingerprints fingerprints = certificate == null
                ? new CertificateFingerprints(string.Empty, string.Empty)
                : KerioTlsConnection.GetFingerprints(certificate);
            result.CertificateSubject = certificate == null ? string.Empty : certificate.Subject;
            result.CertificateMd5 = fingerprints.Md5;
            result.CertificateSha256 = fingerprints.Sha256;
        }
    }

    public enum KerioPhase12Status
    {
        Unknown = 0,
        Connected = 1,
        Disconnecting = 2,
        Disconnected = 3,
        AdministratorRequired = 4,
        WintunMissing = 5,
        CryptoSelfTestFailed = 6,
        AuthenticationFailed = 7,
        UnexpectedResponse = 8,
        ProtocolVersionMismatch = 9,
        ConfigRejected = 10,
        ConfigNotReceived = 11,
        UdpSecretMissing = 12,
        UdpEndpointUnavailable = 13,
        UdpRejected = 14,
        UdpNotConfirmed = 15,
        AdapterConfigurationFailed = 16,
        RekeyRequired = 17,
        ControlConnectionClosed = 18,
        WorkerError = 19,
        HealthCheckFailed = 20
    }

    public sealed class KerioPhase12Progress
    {
        public string State { get; set; }
        public string Message { get; set; }
        public string AssignedVpnIp { get; set; }
        public string VpnSubnet { get; set; }
        public long ConnectedSeconds { get; set; }
        public int WintunPacketsForwarded { get; set; }
        public int UdpPacketsInjected { get; set; }
        public int UdpDecryptFailed { get; set; }
        public int PeriodicUdpKeepAliveSent { get; set; }
        public int ControlKeepAliveSent { get; set; }
        public int ControlKeepAliveReceived { get; set; }
        public int ControlKeepAliveMissed { get; set; }
        public int ControlKeepAliveConsecutiveMisses { get; set; }
        public int RoutesApplied { get; set; }
        public int RoutesSkipped { get; set; }
        public int RouteApplyFailed { get; set; }
        public bool DnsConfigured { get; set; }
        public string EffectiveDns1 { get; set; }
        public bool DnsDirectTestSucceeded { get; set; }
        public bool DnsSystemTestSucceeded { get; set; }
        public bool RekeyValidationRequested { get; set; }
        public bool RekeyCompleted { get; set; }
        public bool RekeyFailed { get; set; }
        public byte ActiveCipherSlot { get; set; }
        public bool PostRekeyHealthPingSucceeded { get; set; }
        public int UdpUnknownCipherSlotDrop { get; set; }
        public bool AutomaticRekeyEnabled { get; set; }
        public int AutomaticRekeyChecks { get; set; }
        public int AutomaticRekeyTriggered { get; set; }
        public int AutomaticRekeyCompleted { get; set; }
        public long ActiveCipherTxBytes { get; set; }
        public long ActiveCipherRxBytes { get; set; }
    }

    public sealed class KerioPhase12Result
    {
        public KerioPhase12Result()
        {
            ControlFrames = new List<KerioCapturedFrame>();
            AppliedRoutes = new List<KerioAppliedRoute>();
            RouteSync = new object();
        }

        public string Host { get; set; }
        public int Port { get; set; }
        public string Username { get; set; }
        public string ProcessArchitecture { get; set; }
        public bool IsAdministrator { get; set; }
        public bool WintunDllPresent { get; set; }
        public uint WintunDriverVersion { get; set; }
        public KerioAesGcmSelfTestResult CryptoSelfTest { get; set; }
        public int TlsAttemptCount { get; set; }
        public string NegotiatedTlsProtocol { get; set; }
        public string TcpRemoteAddress { get; set; }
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
        public List<KerioCapturedFrame> ControlFrames { get; private set; }
        public KerioIpConfig IpConfig { get; set; }
        public KerioRoutes Routes { get; set; }
        public int RoutesFramesReceived;
        public bool InitialRoutesCapturedBeforeAdapter { get; set; }
        public int InitialRoutesCaptureMilliseconds { get; set; }
        public bool InitialRoutesReadyBeforeConnected { get; set; }
        public int InitialRoutesReadyWaitMilliseconds { get; set; }
        public List<KerioAppliedRoute> AppliedRoutes { get; private set; }
        internal object RouteSync { get; private set; }
        public int RoutesApplied { get; set; }
        public int RoutesSkipped { get; set; }
        public int RouteApplyFailed { get; set; }
        public bool RoutesRemovedOnDisconnect { get; set; }
        public KerioDnsConfigurationResult DnsConfiguration { get; set; }
        public bool DnsConfigured { get; set; }
        public bool DnsClearedOnDisconnect { get; set; }
        public string DnsTestNameRequested { get; set; }
        public KerioDnsQueryResult DirectDnsQuery { get; set; }
        public KerioSystemDnsResult SystemDnsQuery { get; set; }
        public string AssignedVpnIp { get; set; }
        public string AssignedSubnetMask { get; set; }
        public string VpnSubnet { get; set; }
        public string UdpSecretSha256 { get; set; }
        public byte CipherSlot { get; set; }
        public string UdpRemoteAddress { get; set; }
        public int UdpRemotePort { get; set; }
        public int UdpLocalPort { get; set; }
        public KerioUdpSecretHandshakeResult UdpRegistration { get; set; }
        public int InitialKeepAliveBytes { get; set; }
        public string AdapterName { get; set; }
        public bool WintunAdapterCreated { get; set; }
        public bool WintunAdapterRemoved { get; set; }
        public WindowsCommandResult AdapterConfiguration { get; set; }
        public bool AdapterConfigured { get; set; }
        public bool AdapterReady { get; set; }
        public int AdapterInterfaceIndex { get; set; }
        public string AdapterOperationalStatus { get; set; }
        public bool ForwardingThreadsStarted { get; set; }
        public string HealthTarget { get; set; }
        public bool HealthTargetAutoSelected { get; set; }
        public bool HealthPingAttempted { get; set; }
        public int HealthPingAttempts { get; set; }
        public bool HealthPingSucceeded { get; set; }
        public string HealthPingStatus { get; set; }
        public string HealthPingAddress { get; set; }
        public long? HealthPingRoundTripMilliseconds { get; set; }
        public int HealthWatchdogChecks;
        public int HealthWatchdogFailures;
        public int HealthWatchdogReconnects;
        public int HealthWatchdogConsecutiveFailures { get; set; }
        public string HealthWatchdogLastStatus { get; set; }
        public long? HealthWatchdogLastRttMilliseconds { get; set; }
        public int WintunPacketsRead;
        public int WintunPacketsForwarded;
        public int WintunPacketsDropped;
        public int OutboundIcmpPackets;
        public int OutboundTcpPackets;
        public int OutboundUdpPackets;
        public int OutboundOtherPackets;
        public int InboundIcmpPackets;
        public int InboundTcpPackets;
        public int InboundUdpPackets;
        public int InboundOtherPackets;
        public int Ipv4ChecksumRepairs;
        public int IcmpChecksumRepairs;
        public int UdpDatagramsReceived;
        public int UdpKeepAliveReceived;
        public int UdpDataReceived;
        public int UdpDecryptFailed;
        public int UdpPacketsInjected;
        public int InboundReplayDropped;
        public int PeriodicUdpKeepAliveSent;
        public int ControlKeepAliveSent;
        public int ControlKeepAliveReceived;
        public int ControlKeepAliveRepliesSent;
        public int ControlKeepAliveMissed;
        public int ControlKeepAliveConsecutiveMisses;
        public int ControlKeepAliveMaxConsecutiveMisses;
        public int ControlKeepAliveRecoveredAfterMiss;
        public DateTime LastControlKeepAliveMissUtc { get; set; }
        public DateTime LastControlKeepAliveReplyUtc { get; set; }
        public int OtherControlFramesReceived;
        public uint LastOutboundSequence { get; set; }
        public uint LastInboundSequence { get; set; }
        public DateTime StartedUtc { get; set; }
        public DateTime ConnectedUtc { get; set; }
        public DateTime EndedUtc { get; set; }
        public DateTime LastUdpReceiveUtc { get; set; }
        public DateTime LastUdpKeepAliveSentUtc { get; set; }
        public DateTime LastControlReceiveUtc { get; set; }
        public long ConnectedSeconds { get; set; }

        // Phase 14 Fix 2 authorization revalidation. The existing Kerio
        // session is disconnected only after a fresh USERNAME/PASSWORD probe
        // is explicitly rejected; transport errors are merely diagnostic.
        public int AuthorizationWatchdogChecks;
        public int AuthorizationWatchdogAllowed;
        public int AuthorizationWatchdogDenied;
        public int AuthorizationWatchdogIndeterminate;
        public DateTime LastAuthorizationWatchdogUtc { get; set; }
        public byte AuthorizationWatchdogLastUserReply { get; set; }
        public byte AuthorizationWatchdogLastPasswordReply { get; set; }
        public string AuthorizationWatchdogLastDetail { get; set; }
        public bool AuthorizationRevokedObserved { get; set; }

        // Phase 12 production re-key policy recovered from Kerio 9.6.1.
        public bool AutomaticRekeyEnabled { get; set; }
        public int AutomaticRekeyCheckMilliseconds { get; set; }
        public long AutomaticRekeyThresholdBytes { get; set; }
        public int AutomaticRekeyChecks;
        public int AutomaticRekeyTriggered;
        public int AutomaticRekeyCompleted;
        public DateTime LastAutomaticRekeyCheckUtc { get; set; }
        public DateTime LastAutomaticRekeyCompletedUtc { get; set; }
        public long ActiveCipherTxBytes { get; set; }
        public long ActiveCipherRxBytes { get; set; }
        public long LastRekeyTriggerTxBytes { get; set; }
        public long LastRekeyTriggerRxBytes { get; set; }
        internal readonly long[] OutboundCipherBytes = new long[2];
        internal readonly long[] InboundCipherBytes = new long[2];

        // Re-key state and diagnostics.
        public bool RekeyValidationRequested { get; set; }
        public bool RekeyValidationAttempted { get; set; }
        public int RekeyQuerySent;
        public int RekeyReplyReceived;
        public int RekeyReplyPayloadLength { get; set; }
        public bool RekeyInProgress { get; set; }
        public bool RekeyCompleted { get; set; }
        public bool RekeyFailed { get; set; }
        public bool ServerInitiatedRekeyObserved { get; set; }
        public byte RekeyOldSlot { get; set; }
        public byte RekeyNewSlot { get; set; }
        public string RekeyRequestSafeDescription { get; set; }
        public string RekeyFailureReason { get; set; }
        public DateTime RekeySentUtc { get; set; }
        public DateTime RekeyCompletedUtc { get; set; }
        public bool PostRekeyHealthPingAttempted { get; set; }
        public int PostRekeyHealthPingAttempts { get; set; }
        public bool PostRekeyHealthPingSucceeded { get; set; }
        public string PostRekeyHealthStatus { get; set; }
        public long? PostRekeyHealthRttMilliseconds { get; set; }
        public byte LastOutboundCipherSlot { get; set; }
        public byte LastInboundCipherSlot { get; set; }
        public int UdpUnknownCipherSlotDrop;
        public bool RekeyReplayWindowReset { get; set; }
        public uint RekeyNewSlotFirstRxSequence { get; set; }
        public int RekeyNewSlotAcceptedPackets;
        public int RekeyNewSlotReplayDropped;

        public bool RekeyObserved { get; set; }
        public bool ServerErrorObserved { get; set; }
        public string ServerErrorPayloadHex { get; set; }
        public string ServerErrorText { get; set; }
        public bool ServerDisconnectObserved { get; set; }
        public bool ControlConnectionClosed { get; set; }
        public bool ControlReaderActive { get; set; }
        public int ControlReaderFrames;
        public string TerminationReason { get; set; }
        public KerioPhase12Status Status { get; set; }
        public string Message { get; set; }
    }
}
