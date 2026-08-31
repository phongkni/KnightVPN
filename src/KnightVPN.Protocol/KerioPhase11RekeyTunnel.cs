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
    /// Phase 11 keeps the recovered Kerio 4090 tunnel online until the caller
    /// cancels it. It forwards normal IPv4 traffic for the assigned VPN subnet
    /// plus explicit non-default IPv4 networks supplied by Kerio ROUTES,
    /// maintains UDP and TLS keepalives, uses a replay window, and removes the
    /// Wintun adapter/routes on disconnect. It also applies Kerio DNS only to
    /// the temporary Wintun adapter and restores it by deleting the adapter.
    ///
    /// Deliberate limits in this phase: no default route, no global NRPT/DNS
    /// search policy, and no IPv6. Phase 11 can perform one controlled Kerio
    /// protocol-v4 Q_KEYCHANGE/R_KEYCHANGE validation after connect. It keeps
    /// both cipher slots available during the transition and promotes the new
    /// slot only after R_KEYCHANGE. Production re-key trigger policy is not
    /// enabled yet; unexpected server-initiated Q_KEYCHANGE stops safely.
    /// </summary>
    public static class KerioPhase11RekeyTunnel
    {
        public const string AdapterName = "KnightVPN";
        private const int UdpKeepAliveMilliseconds = 4000;
        private const int ControlKeepAliveMilliseconds = 60000;

        public static KerioPhase11Result Run(
            string host,
            int port,
            string username,
            string password,
            string fingerprint,
            string requestedHealthTarget,
            string requestedDnsTestName,
            bool validateRekeyOnce,
            CancellationToken cancellationToken,
            Action<KerioPhase11Progress> progressCallback)
        {
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentException("Username is required.", "username");
            if (password == null)
                throw new ArgumentNullException("password");
            if (string.IsNullOrWhiteSpace(fingerprint))
                throw new ArgumentException("Certificate fingerprint is required for Phase 11.", "fingerprint");

            KerioPhase11Result result = new KerioPhase11Result();
            result.Host = host;
            result.Port = port;
            result.Username = username;
            result.AdapterName = AdapterName;
            result.DnsTestNameRequested = requestedDnsTestName == null ? string.Empty : requestedDnsTestName.Trim();
            result.RekeyValidationRequested = validateRekeyOnce;
            result.ProcessArchitecture = IntPtr.Size == 8 ? "64-bit" : "32-bit";
            result.IsAdministrator = WindowsTunnelConfigurator.IsAdministrator();
            result.StartedUtc = DateTime.UtcNow;

            if (!result.IsAdministrator)
            {
                result.Status = KerioPhase11Status.AdministratorRequired;
                result.Message = "Phase 11 requires Administrator rights.";
                return result;
            }

            result.WintunDllPresent = WintunAdapter.IsDllPresent(AppDomain.CurrentDomain.BaseDirectory);
            if (!result.WintunDllPresent)
            {
                result.Status = KerioPhase11Status.WintunMissing;
                result.Message = "wintun.dll is missing next to KnightVPN.Client.exe. Run Prepare-Wintun.cmd.";
                return result;
            }

            result.CryptoSelfTest = KerioAesGcmCng.RunSelfTest();
            if (result.CryptoSelfTest == null || !result.CryptoSelfTest.Passed)
            {
                result.Status = KerioPhase11Status.CryptoSelfTestFailed;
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
                            result.Status = KerioPhase11Status.ConfigNotReceived;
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
                            result.Status = KerioPhase11Status.UdpSecretMissing;
                            result.Message = "R_IPCONFIG did not contain the expected UDP secret.";
                            return result;
                        }

                        IPEndPoint remote = connection.GetRemoteEndPoint();
                        if (remote == null || remote.AddressFamily != AddressFamily.InterNetwork)
                        {
                            result.Status = KerioPhase11Status.UdpEndpointUnavailable;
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
                                    ? KerioPhase11Status.UdpRejected
                                    : KerioPhase11Status.UdpNotConfirmed;
                                result.Message = "Kerio UDP registration was not confirmed.";
                                return result;
                            }

                            byte[] initialKeepAlive = KerioUdpDataProtocol.BuildKeepAliveDatagram();
                            try { result.InitialKeepAliveBytes = udp.Send(initialKeepAlive); }
                            finally { Array.Clear(initialKeepAlive, 0, initialKeepAlive.Length); }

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
                                    result.Status = KerioPhase11Status.AdapterConfigurationFailed;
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
                                    result.Status = KerioPhase11Status.AdapterConfigurationFailed;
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

                                result.Status = KerioPhase11Status.Connected;
                                result.Message = result.DnsConfigured ? "KnightVPN routed tunnel + Kerio DNS are connected." : "KnightVPN routed tunnel is connected; DNS configuration reported a warning.";
                                result.ConnectedUtc = DateTime.UtcNow;
                                Report(progressCallback, result, "Connected",
                                    "Connected: " + result.AssignedVpnIp + "/" + MaskToPrefix(result.AssignedSubnetMask));

                                try
                                {
                                    RunPersistentForwarding(
                                        connection,
                                        adapter,
                                        udp,
                                        cipherSet,
                                        result,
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
            if (result.Status == KerioPhase11Status.Connected || result.Status == KerioPhase11Status.Disconnecting)
            {
                result.Status = KerioPhase11Status.Disconnected;
                result.Message = "Disconnected cleanly; Wintun adapter removed.";
            }
            return result;
        }

        private static void AuthenticateAndNegotiate(
            KerioTlsConnection connection,
            string username,
            string password,
            KerioPhase11Result result)
        {
            connection.SendVersion(KerioProtocol.ClientProtocolVersion);
            KerioProtocol.Frame versionResponse = connection.Receive();
            result.VersionResponseType = versionResponse.Type;
            result.VersionResponsePayloadHex = KerioProtocol.ToHex(versionResponse.Payload);
            if (versionResponse.Type != (byte)KerioProtocol.MessageType.Version ||
                versionResponse.Payload == null || versionResponse.Payload.Length != 1)
            {
                result.Status = KerioPhase11Status.UnexpectedResponse;
                result.Message = "Unexpected Kerio VERSION response.";
                return;
            }

            result.ServerProtocolVersion = versionResponse.Payload[0];
            if (result.ServerProtocolVersion.Value != KerioProtocol.ClientProtocolVersion)
            {
                result.Status = KerioPhase11Status.ProtocolVersionMismatch;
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
                    ? KerioPhase11Status.AuthenticationFailed
                    : KerioPhase11Status.UnexpectedResponse;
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
                    ? KerioPhase11Status.AuthenticationFailed
                    : KerioPhase11Status.UnexpectedResponse;
                result.Message = "Kerio PASSWORD stage failed.";
                return;
            }

            result.AuthenticationSucceeded = true;
        }

        private static void ReadInitialConfig(KerioTlsConnection connection, KerioPhase11Result result)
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
                    result.Status = KerioPhase11Status.ConfigRejected;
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
            KerioPhase11Result result,
            CancellationToken cancellationToken,
            Action<KerioPhase11Progress> progressCallback)
        {
            object udpSendLock = new object();
            object controlSendLock = new object();
            object errorLock = new object();
            ManualResetEvent stop = new ManualResetEvent(false);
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
                                            Interlocked.Increment(ref result.WintunPacketsForwarded);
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
            outbound.Name = "KnightVPN-P11-Wintun-To-Kerio";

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
            inbound.Name = "KnightVPN-P11-Kerio-To-Wintun";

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
            udpKeepAlive.Name = "KnightVPN-P11-UDP-KeepAlive";

            Thread controlThread = new Thread(delegate()
            {
                // The official 9.6.1 client creates a fresh AES configuration,
                // installs it as a secondary cipher, sends Q_KEYCHANGE, then
                // promotes that slot after R_KEYCHANGE. Phase 11 performs one
                // controlled validation exchange after the tunnel has been up
                // for 15 seconds. Afterwards normal Q/R_KEEPALIVE continues.
                int nextWait = 15000;
                try
                {
                    while (!stop.WaitOne(nextWait) && !cancellationToken.IsCancellationRequested)
                    {
                        if (result.RekeyValidationRequested && !result.RekeyValidationAttempted)
                        {
                            result.RekeyValidationAttempted = true;
                            result.RekeyOldSlot = cipherSet.PrimarySlot;
                            result.RekeyNewSlot = cipherSet.GetAlternateSlot();

                            using (KerioKeyChangeRequest rekey = KerioKeyChangeRequest.Create(result.RekeyNewSlot))
                            {
                                byte[] newKey = null;
                                try
                                {
                                    newKey = rekey.GetAesKeyCopy();
                                    cipherSet.AddSecondary(result.RekeyNewSlot, newKey);
                                    // Kerio may restart DATA sequence numbering when a new
                                    // cipher generation is installed. Keep replay state per
                                    // slot and reset the slot exactly when its key changes.
                                    inboundWindows.Reset(result.RekeyNewSlot);
                                    result.RekeyReplayWindowReset = true;
                                    result.RekeyRequestSafeDescription = rekey.GetSafeDescription();
                                    result.RekeyInProgress = true;
                                    result.RekeySentUtc = DateTime.UtcNow;
                                    lock (controlSendLock)
                                        control.Send((byte)KerioProtocol.MessageType.QueryKeyChange, rekey.GetPayloadForSend());
                                    Interlocked.Increment(ref result.RekeyQuerySent);
                                }
                                finally
                                {
                                    if (newKey != null) Array.Clear(newKey, 0, newKey.Length);
                                }
                            }

                            Stopwatch rekeyWait = Stopwatch.StartNew();
                            bool gotRekeyReply = false;
                            while (rekeyWait.ElapsedMilliseconds < 8000 && !gotRekeyReply &&
                                   !stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
                            {
                                int remaining = 8000 - (int)rekeyWait.ElapsedMilliseconds;
                                if (remaining < 250) remaining = 250;
                                control.SetReceiveTimeout(remaining);

                                KerioProtocol.Frame frame;
                                try { frame = control.Receive(); }
                                catch (EndOfStreamException)
                                {
                                    result.ControlConnectionClosed = true;
                                    result.TerminationReason = "Kerio closed the TLS control channel during re-key.";
                                    result.RekeyFailed = true;
                                    stop.Set();
                                    break;
                                }
                                catch (IOException ex)
                                {
                                    if (KerioTlsConnection.IsReadTimeout(ex))
                                    {
                                        result.RekeyFailed = true;
                                        result.RekeyFailureReason = "R_KEYCHANGE timed out.";
                                        result.TerminationReason = "Kerio R_KEYCHANGE reply timed out.";
                                        stop.Set();
                                        break;
                                    }
                                    throw;
                                }

                                ControlFrameOutcome outcome = ProcessControlFrame(
                                    control,
                                    controlSendLock,
                                    cipherSet,
                                    result,
                                    frame);
                                if (outcome == ControlFrameOutcome.RekeyReply)
                                    gotRekeyReply = true;
                                else if (outcome == ControlFrameOutcome.Fatal)
                                {
                                    stop.Set();
                                    break;
                                }
                            }

                            if (!gotRekeyReply && !stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
                            {
                                result.RekeyFailed = true;
                                result.RekeyFailureReason = "R_KEYCHANGE was not received within the validation window.";
                                result.TerminationReason = result.RekeyFailureReason;
                                stop.Set();
                                break;
                            }

                            nextWait = 1000;
                            continue;
                        }

                        lock (controlSendLock)
                            control.Send((byte)KerioProtocol.MessageType.QueryKeepAlive, new byte[] { 0 });
                        Interlocked.Increment(ref result.ControlKeepAliveSent);
                        nextWait = ControlKeepAliveMilliseconds;

                        Stopwatch replyWait = Stopwatch.StartNew();
                        bool gotKeepAliveReply = false;
                        while (replyWait.ElapsedMilliseconds < 6000 && !gotKeepAliveReply &&
                               !stop.WaitOne(0) && !cancellationToken.IsCancellationRequested)
                        {
                            int remaining = 6000 - (int)replyWait.ElapsedMilliseconds;
                            if (remaining < 250) remaining = 250;
                            control.SetReceiveTimeout(remaining);

                            KerioProtocol.Frame frame;
                            try { frame = control.Receive(); }
                            catch (EndOfStreamException)
                            {
                                result.ControlConnectionClosed = true;
                                result.TerminationReason = "Kerio closed the TLS control channel.";
                                stop.Set();
                                break;
                            }
                            catch (IOException ex)
                            {
                                if (KerioTlsConnection.IsReadTimeout(ex))
                                {
                                    result.TerminationReason = "Kerio TLS keepalive reply timed out.";
                                    result.ControlConnectionClosed = true;
                                    stop.Set();
                                    break;
                                }
                                throw;
                            }

                            ControlFrameOutcome outcome = ProcessControlFrame(
                                control,
                                controlSendLock,
                                cipherSet,
                                result,
                                frame);
                            if (outcome == ControlFrameOutcome.KeepAliveReply)
                                gotKeepAliveReply = true;
                            else if (outcome == ControlFrameOutcome.Fatal)
                            {
                                stop.Set();
                                break;
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    StoreWorkerError(errorLock, ref workerError, ex);
                    stop.Set();
                }
            });
            controlThread.IsBackground = true;
            controlThread.Name = "KnightVPN-P11-Control";

            outbound.Start();
            inbound.Start();
            udpKeepAlive.Start();
            controlThread.Start();
            result.ForwardingThreadsStarted = true;

            // Prove the Windows stack is usable immediately, then leave the
            // tunnel online for normal manual traffic until Disconnect.
            Thread.Sleep(800);
            RunHealthPing(result, 3);
            RunDnsTests(result);
            Report(progressCallback, result, "Connected",
                result.HealthPingSucceeded
                    ? "Connected; health ping OK (" + result.HealthPingRoundTripMilliseconds + " ms)."
                    : "Connected; health ping did not answer, tunnel remains active.");

            Stopwatch statsClock = Stopwatch.StartNew();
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

                if (statsClock.ElapsedMilliseconds >= 1000)
                {
                    result.ConnectedSeconds = (long)(DateTime.UtcNow - result.ConnectedUtc).TotalSeconds;
                    Report(progressCallback, result, "Connected", null);
                    statsClock.Restart();
                }
            }

            if (cancellationToken.IsCancellationRequested)
            {
                result.Status = KerioPhase11Status.Disconnecting;
                result.TerminationReason = "User requested disconnect.";
            }
            else if (workerError != null)
            {
                result.Status = KerioPhase11Status.WorkerError;
                result.TerminationReason = workerError.GetType().Name + ": " + workerError.Message;
            }
            else if (result.RekeyFailed || result.ServerInitiatedRekeyObserved)
            {
                result.Status = KerioPhase11Status.RekeyRequired;
            }
            else if (result.ControlConnectionClosed)
            {
                result.Status = KerioPhase11Status.ControlConnectionClosed;
            }

            stop.Set();
            JoinQuiet(outbound, 2000);
            JoinQuiet(inbound, 2000);
            JoinQuiet(udpKeepAlive, 2000);
            JoinQuiet(controlThread, 7000);
            stop.Dispose();
            result.ConnectedSeconds = (long)(DateTime.UtcNow - result.ConnectedUtc).TotalSeconds;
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
            KerioPhase11Result result,
            KerioProtocol.Frame frame)
        {
            result.LastControlReceiveUtc = DateTime.UtcNow;

            if (frame.Type == (byte)KerioProtocol.MessageType.ReplyKeepAlive)
            {
                Interlocked.Increment(ref result.ControlKeepAliveReceived);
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
                return ControlFrameOutcome.RekeyReply;
            }

            if (frame.Type == (byte)KerioProtocol.MessageType.QueryKeyChange)
            {
                result.RekeyObserved = true;
                result.ServerInitiatedRekeyObserved = true;
                result.RekeyFailed = true;
                result.RekeyFailureReason = "Server-initiated Q_KEYCHANGE is not implemented in Phase 11.";
                result.TerminationReason = result.RekeyFailureReason;
                return ControlFrameOutcome.Fatal;
            }

            if (frame.Type == (byte)KerioProtocol.MessageType.Error)
            {
                result.ServerErrorObserved = true;
                result.TerminationReason = "Kerio returned an ERR control frame.";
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

        private static KerioUdpSecretHandshakeResult RegisterUdpSecret(
            KerioTlsConnection controlConnection,
            KerioUdpSession udp,
            byte[] secret,
            int maxAttempts,
            KerioPhase11Result owner)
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

        private static string ResolveHealthTarget(KerioPhase11Result result, string requestedTarget, out bool autoSelected)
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

        private static bool IsAllowedOutboundDestination(string destination, KerioPhase11Result result)
        {
            if (KerioUdpDataChannel.IsAddressInSubnet(destination, result.VpnSubnet, result.AssignedSubnetMask))
                return true;
            lock (result.RouteSync)
                return WindowsKerioRouteManager.ContainsDestination(result.AppliedRoutes, destination);
        }

        private static void ApplyLatestRoutes(KerioPhase11Result result)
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

        private static bool IsAcceptableInboundDestination(string destination, KerioPhase11Result result)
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

        private static void RunDnsTests(KerioPhase11Result result)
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

        private static void RunPostRekeyHealthPing(KerioPhase11Result result, int attempts)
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

        private static void RunHealthPing(KerioPhase11Result result, int attempts)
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
            Action<KerioPhase11Progress> callback,
            KerioPhase11Result result,
            string state,
            string message)
        {
            if (callback == null) return;
            callback(new KerioPhase11Progress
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
                UdpUnknownCipherSlotDrop = result.UdpUnknownCipherSlotDrop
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

        private static void FillCertificate(KerioPhase11Result result, X509Certificate2 certificate)
        {
            CertificateFingerprints fingerprints = certificate == null
                ? new CertificateFingerprints(string.Empty, string.Empty)
                : KerioTlsConnection.GetFingerprints(certificate);
            result.CertificateSubject = certificate == null ? string.Empty : certificate.Subject;
            result.CertificateMd5 = fingerprints.Md5;
            result.CertificateSha256 = fingerprints.Sha256;
        }
    }

    public enum KerioPhase11Status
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
        WorkerError = 19
    }

    public sealed class KerioPhase11Progress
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
    }

    public sealed class KerioPhase11Result
    {
        public KerioPhase11Result()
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

        // Phase 11 controlled protocol-v4 cipher re-key validation.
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
        public bool ControlConnectionClosed { get; set; }
        public string TerminationReason { get; set; }
        public KerioPhase11Status Status { get; set; }
        public string Message { get; set; }
    }
}
