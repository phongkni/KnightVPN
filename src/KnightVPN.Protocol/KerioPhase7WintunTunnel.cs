using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography.X509Certificates;
using System.Threading;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Phase 7 is the first Windows-stack end-to-end tunnel test. It creates a
    /// temporary Wintun L3 adapter, assigns only the Kerio VPN IPv4/mask,
    /// forwards IPv4 packets in that assigned subnet through Kerio UDP DATA,
    /// injects authenticated inbound IPv4 packets back into Wintun, and asks
    /// the normal Windows Ping API to reach one host through that adapter.
    ///
    /// Deliberate limits: no default route, no DNS changes, no IPv6, no route
    /// list expansion, no persistence, and a short bounded test window.
    /// </summary>
    public static class KerioPhase7WintunTunnel
    {
        public const string AdapterName = "KnightVPN";

        public static KerioPhase7WintunResult Run(
            string host,
            int port,
            string username,
            string password,
            string fingerprint,
            string requestedPingTarget,
            int connectTimeoutMilliseconds,
            int configFrameTimeoutMilliseconds,
            int maxConfigFrames,
            int udpMaxAttempts,
            int testWindowMilliseconds)
        {
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentException("Username is required.", "username");
            if (password == null)
                throw new ArgumentNullException("password");
            if (string.IsNullOrWhiteSpace(fingerprint))
                throw new ArgumentException("Certificate fingerprint is required for Phase 7.", "fingerprint");
            if (testWindowMilliseconds < 3000) testWindowMilliseconds = 3000;
            if (testWindowMilliseconds > 30000) testWindowMilliseconds = 30000;

            KerioPhase7WintunResult result = new KerioPhase7WintunResult();
            result.Host = host;
            result.Port = port;
            result.Username = username;
            result.TestWindowMilliseconds = testWindowMilliseconds;
            result.AdapterName = AdapterName;
            result.ProcessArchitecture = IntPtr.Size == 8 ? "64-bit" : "32-bit";
            result.IsAdministrator = WindowsTunnelConfigurator.IsAdministrator();

            if (!result.IsAdministrator)
            {
                result.Status = KerioPhase7WintunStatus.AdministratorRequired;
                result.Message = "Phase 7 requires Administrator rights to create/configure the temporary Wintun adapter.";
                return result;
            }

            string baseDirectory = AppDomain.CurrentDomain.BaseDirectory;
            result.WintunDllPresent = WintunAdapter.IsDllPresent(baseDirectory);
            if (!result.WintunDllPresent)
            {
                result.Status = KerioPhase7WintunStatus.WintunMissing;
                result.Message = "wintun.dll is missing next to KnightVPN.Client.exe. Run Prepare-Wintun.cmd before building/testing Phase 7.";
                return result;
            }

            result.CryptoSelfTest = KerioAesGcmCng.RunSelfTest();
            if (result.CryptoSelfTest == null || !result.CryptoSelfTest.Passed)
            {
                result.Status = KerioPhase7WintunStatus.CryptoSelfTestFailed;
                result.Message = "Windows CNG AES-GCM self-test failed; network authentication was not attempted.";
                return result;
            }

            using (KerioTlsConnection connection = KerioTlsConnection.Connect(
                host, port, fingerprint, false, connectTimeoutMilliseconds))
            {
                result.TlsAttemptCount = connection.TlsAttemptCount;
                result.NegotiatedTlsProtocol = connection.NegotiatedTlsProtocol;
                result.TcpRemoteAddress = connection.ConnectedRemoteAddress;
                FillCertificate(result, connection.RemoteCertificate);

                connection.SendVersion(KerioProtocol.ClientProtocolVersion);
                KerioProtocol.Frame versionResponse = connection.Receive();
                result.VersionResponseType = versionResponse.Type;
                result.VersionResponsePayloadHex = KerioProtocol.ToHex(versionResponse.Payload);
                if (versionResponse.Type != (byte)KerioProtocol.MessageType.Version ||
                    versionResponse.Payload == null || versionResponse.Payload.Length != 1)
                {
                    result.Status = KerioPhase7WintunStatus.UnexpectedResponse;
                    result.Message = "Unexpected Kerio VERSION response.";
                    return result;
                }

                result.ServerProtocolVersion = versionResponse.Payload[0];
                if (result.ServerProtocolVersion.Value != KerioProtocol.ClientProtocolVersion)
                {
                    result.Status = KerioPhase7WintunStatus.ProtocolVersionMismatch;
                    result.Message = "Kerio protocol version mismatch.";
                    return result;
                }

                connection.Send((byte)KerioProtocol.MessageType.Username, KerioProtocol.EncodeNullTerminatedUtf8(username));
                KerioProtocol.Frame usernameResponse = connection.Receive();
                result.UsernameResponseType = usernameResponse.Type;
                result.UsernameResponsePayloadHex = KerioProtocol.ToHex(usernameResponse.Payload);
                if (usernameResponse.Type != (byte)KerioProtocol.MessageType.Ok)
                {
                    result.Status = usernameResponse.Type == (byte)KerioProtocol.MessageType.Error
                        ? KerioPhase7WintunStatus.AuthenticationFailed
                        : KerioPhase7WintunStatus.UnexpectedResponse;
                    result.Message = "Kerio USERNAME stage failed.";
                    return result;
                }

                connection.Send((byte)KerioProtocol.MessageType.Password, KerioProtocol.EncodeNullTerminatedUtf8(password));
                KerioProtocol.Frame passwordResponse = connection.Receive();
                result.PasswordResponseType = passwordResponse.Type;
                result.PasswordResponsePayloadHex = KerioProtocol.ToHex(passwordResponse.Payload);
                if (passwordResponse.Type != (byte)KerioProtocol.MessageType.Ok)
                {
                    result.Status = passwordResponse.Type == (byte)KerioProtocol.MessageType.Error
                        ? KerioPhase7WintunStatus.AuthenticationFailed
                        : KerioPhase7WintunStatus.UnexpectedResponse;
                    result.Message = "Kerio PASSWORD stage failed.";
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
                                result.Status = KerioPhase7WintunStatus.ConfigNotReceived;
                                result.Message = "Kerio closed TLS before R_IPCONFIG.";
                                return result;
                            }
                            catch (IOException ex)
                            {
                                if (KerioTlsConnection.IsReadTimeout(ex))
                                {
                                    result.Status = KerioPhase7WintunStatus.ConfigNotReceived;
                                    result.Message = "Timed out waiting for R_IPCONFIG.";
                                    return result;
                                }
                                throw;
                            }

                            result.ControlFrames.Add(KerioCapturedFrame.Create(frame));
                            if (frame.Type == (byte)KerioProtocol.MessageType.Error)
                            {
                                result.Status = KerioPhase7WintunStatus.ConfigRejected;
                                result.Message = "Kerio rejected Q_IPCONFIG.";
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
                            result.Status = KerioPhase7WintunStatus.ConfigNotReceived;
                            result.Message = result.IpConfig == null
                                ? "R_IPCONFIG was not received."
                                : "R_IPCONFIG could not be decoded: " + result.IpConfig.Error;
                            return result;
                        }

                        result.AssignedVpnIp = result.IpConfig.IpAddress;
                        result.AssignedSubnetMask = result.IpConfig.SubnetMask;
                        result.UdpSecretSha256 = result.IpConfig.UdpSecretSha256;

                        bool autoSelected;
                        result.PingTarget = KerioEncryptedProbe.ResolveTarget(
                            result.AssignedVpnIp,
                            result.AssignedSubnetMask,
                            requestedPingTarget,
                            out autoSelected);
                        result.PingTargetAutoSelected = autoSelected;

                        udpSecret = result.IpConfig.GetUdpSecretCopy();
                        result.IpConfig.ClearSensitiveMaterial();
                        if (udpSecret == null || udpSecret.Length != KerioUdpSecretHandshake.SecretLength)
                        {
                            result.Status = KerioPhase7WintunStatus.UdpSecretMissing;
                            result.Message = "R_IPCONFIG did not contain the expected UDP secret.";
                            return result;
                        }

                        IPEndPoint remote = connection.GetRemoteEndPoint();
                        if (remote == null || remote.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                        {
                            result.Status = KerioPhase7WintunStatus.UdpEndpointUnavailable;
                            result.Message = "Could not determine an IPv4 Kerio UDP endpoint.";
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
                                    ? KerioPhase7WintunStatus.UdpRejected
                                    : KerioPhase7WintunStatus.UdpNotConfirmed;
                                result.Message = "Kerio UDP registration was not confirmed.";
                                return result;
                            }

                            byte[] keepAlive = KerioUdpDataProtocol.BuildKeepAliveDatagram();
                            try
                            {
                                result.InitialKeepAliveBytes = udp.Send(keepAlive);
                            }
                            finally
                            {
                                Array.Clear(keepAlive, 0, keepAlive.Length);
                            }

                            try
                            {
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
                                        result.Status = KerioPhase7WintunStatus.AdapterConfigurationFailed;
                                        result.Message = "Wintun adapter was created, but Windows IPv4 configuration failed.";
                                        return result;
                                    }

                                    int interfaceIndex;
                                    string operationalStatus;
                                    result.AdapterReady = WindowsTunnelConfigurator.WaitForIpv4Ready(
                                        AdapterName,
                                        result.AssignedVpnIp,
                                        6000,
                                        out interfaceIndex,
                                        out operationalStatus);
                                    result.AdapterInterfaceIndex = interfaceIndex;
                                    result.AdapterOperationalStatus = operationalStatus;
                                    if (!result.AdapterReady)
                                    {
                                        result.Status = KerioPhase7WintunStatus.AdapterConfigurationFailed;
                                        result.Message = "Windows did not report the assigned IPv4 address as ready on the Wintun adapter within 6 seconds.";
                                        return result;
                                    }

                                    RunForwardingTest(adapter, udp, aesKey, result, testWindowMilliseconds);
                                }
                                result.WintunAdapterRemoved = true;
                            }
                            catch (DllNotFoundException ex)
                            {
                                result.Status = KerioPhase7WintunStatus.WintunMissing;
                                result.Message = "Could not load wintun.dll: " + ex.Message;
                                return result;
                            }
                            catch (BadImageFormatException ex)
                            {
                                result.Status = KerioPhase7WintunStatus.WintunArchitectureMismatch;
                                result.Message = "wintun.dll architecture does not match the KnightVPN process: " + ex.Message;
                                return result;
                            }
                            catch (Win32Exception ex)
                            {
                                result.Status = KerioPhase7WintunStatus.WintunFailed;
                                result.Message = "Wintun/Windows networking failed: " + ex.Message;
                                return result;
                            }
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

            if (result.WindowsPingSucceeded && result.WintunPacketsForwarded > 0 && result.UdpPacketsInjected > 0)
            {
                result.Status = KerioPhase7WintunStatus.Success;
                result.Message = "Windows IP traffic crossed the temporary Wintun adapter and Kerio encrypted UDP tunnel end-to-end.";
            }
            else if (result.WintunPacketsForwarded > 0 && result.UdpPacketsInjected > 0)
            {
                result.Status = KerioPhase7WintunStatus.ForwardingConfirmed;
                result.Message = "Bidirectional Wintun/Kerio forwarding was observed, but the selected Windows ping did not report success.";
            }
            else
            {
                result.Status = KerioPhase7WintunStatus.Inconclusive;
                result.Message = "The temporary adapter was created, but full bidirectional Windows-stack forwarding was not confirmed in the bounded test window.";
            }
            return result;
        }

        private static void RunForwardingTest(
            WintunAdapter adapter,
            KerioUdpSession udp,
            byte[] aesKey,
            KerioPhase7WintunResult result,
            int testWindowMilliseconds)
        {
            ManualResetEvent stop = new ManualResetEvent(false);
            object udpSendLock = new object();
            object errorLock = new object();
            Exception workerError = null;
            int wintunRead = 0;
            int wintunForwarded = 0;
            int wintunDropped = 0;
            int targetEchoSeen = 0;
            int targetEchoForwarded = 0;
            int ipv4ChecksumRepairs = 0;
            int icmpChecksumRepairs = 0;
            int udpReceived = 0;
            int udpKeepAliveReceived = 0;
            int udpDataReceived = 0;
            int udpDecryptFailed = 0;
            int udpInjected = 0;
            int replayDropped = 0;
            int keepAliveSent = 0;
            uint outboundSequence = 1;
            uint lastInboundSequence = 0;

            Thread outbound = new Thread(delegate()
            {
                try
                {
                    while (!stop.WaitOne(0))
                    {
                        byte[] ipPacket;
                        if (!adapter.TryReadPacket(250, out ipPacket))
                            continue;

                        try
                        {
                            Interlocked.Increment(ref wintunRead);

                            // Phase 7 Fix 1 deliberately forwards only the ICMP
                            // Echo Requests generated by our bounded Windows Ping
                            // test. Background broadcast/multicast/Windows traffic
                            // must not consume Kerio packet sequence numbers while
                            // we are proving the Wintun path.
                            string source;
                            string destination;
                            ushort icmpIdentifier;
                            ushort icmpSequence;
                            int ipTotalLength;
                            byte ttl;
                            if (!KerioUdpDataChannel.TryGetIcmpEchoRequest(
                                ipPacket,
                                out source,
                                out destination,
                                out icmpIdentifier,
                                out icmpSequence,
                                out ipTotalLength,
                                out ttl))
                            {
                                Interlocked.Increment(ref wintunDropped);
                                continue;
                            }

                            if (!string.Equals(source, result.AssignedVpnIp, StringComparison.OrdinalIgnoreCase) ||
                                !string.Equals(destination, result.PingTarget, StringComparison.OrdinalIgnoreCase))
                            {
                                Interlocked.Increment(ref wintunDropped);
                                continue;
                            }

                            Interlocked.Increment(ref targetEchoSeen);
                            result.LastTargetIcmpIdentifier = icmpIdentifier;
                            result.LastTargetIcmpSequence = icmpSequence;
                            result.LastTargetIcmpTtl = ttl;
                            result.LastTargetIpv4Length = ipTotalLength;

                            bool ipChecksumRepaired;
                            bool icmpChecksumRepaired;
                            byte[] preparedPacket = KerioUdpDataChannel.PrepareIpv4ForTunnel(
                                ipPacket,
                                out ipChecksumRepaired,
                                out icmpChecksumRepaired);
                            try
                            {
                                if (ipChecksumRepaired)
                                    Interlocked.Increment(ref ipv4ChecksumRepairs);
                                if (icmpChecksumRepaired)
                                    Interlocked.Increment(ref icmpChecksumRepairs);

                                uint sequence = outboundSequence++;
                                if (sequence == 0)
                                    sequence = outboundSequence++;

                                ushort checksum;
                                byte[] datagram = KerioUdpDataChannel.EncryptIpv4(
                                    aesKey,
                                    result.CipherSlot,
                                    preparedPacket,
                                    sequence,
                                    out checksum);
                                try
                                {
                                    lock (udpSendLock)
                                    {
                                        int sent = udp.Send(datagram);
                                        if (sent == datagram.Length)
                                        {
                                            Interlocked.Increment(ref wintunForwarded);
                                            Interlocked.Increment(ref targetEchoForwarded);
                                        }
                                    }
                                }
                                finally
                                {
                                    Array.Clear(datagram, 0, datagram.Length);
                                }
                            }
                            finally
                            {
                                Array.Clear(preparedPacket, 0, preparedPacket.Length);
                            }
                        }
                        finally
                        {
                            if (ipPacket != null) Array.Clear(ipPacket, 0, ipPacket.Length);
                        }
                    }
                }
                catch (Exception ex)
                {
                    StoreWorkerError(errorLock, ref workerError, ex);
                    stop.Set();
                }
            });
            outbound.IsBackground = true;
            outbound.Name = "KnightVPN-Wintun-To-Kerio";

            Thread inbound = new Thread(delegate()
            {
                try
                {
                    while (!stop.WaitOne(0))
                    {
                        byte[] datagram;
                        if (!udp.TryReceive(250, out datagram))
                            continue;

                        try
                        {
                            Interlocked.Increment(ref udpReceived);
                            if (datagram.Length >= 3 &&
                                datagram[0] == KerioProtocol.Magic &&
                                datagram[1] == KerioUdpDataProtocol.ProtocolId &&
                                datagram[2] == KerioUdpDataProtocol.TypeKeepAlive)
                            {
                                Interlocked.Increment(ref udpKeepAliveReceived);
                                continue;
                            }

                            if (datagram.Length < 3 || datagram[2] != KerioUdpDataProtocol.TypeData)
                                continue;

                            Interlocked.Increment(ref udpDataReceived);
                            KerioDecryptedIpv4Packet decrypted;
                            string error;
                            if (!KerioUdpDataChannel.TryDecryptIpv4(datagram, aesKey, out decrypted, out error))
                            {
                                Interlocked.Increment(ref udpDecryptFailed);
                                continue;
                            }

                            try
                            {
                                if (lastInboundSequence != 0 && decrypted.PacketSequence <= lastInboundSequence)
                                {
                                    Interlocked.Increment(ref replayDropped);
                                    continue;
                                }
                                lastInboundSequence = decrypted.PacketSequence;

                                string destination = KerioUdpDataChannel.GetIpv4Destination(decrypted.IpPacket);
                                if (!string.Equals(destination, result.AssignedVpnIp, StringComparison.OrdinalIgnoreCase))
                                {
                                    Interlocked.Increment(ref wintunDropped);
                                    continue;
                                }

                                adapter.WritePacket(decrypted.IpPacket);
                                Interlocked.Increment(ref udpInjected);
                            }
                            finally
                            {
                                if (decrypted != null && decrypted.IpPacket != null)
                                    Array.Clear(decrypted.IpPacket, 0, decrypted.IpPacket.Length);
                            }
                        }
                        finally
                        {
                            Array.Clear(datagram, 0, datagram.Length);
                        }
                    }
                }
                catch (Exception ex)
                {
                    StoreWorkerError(errorLock, ref workerError, ex);
                    stop.Set();
                }
            });
            inbound.IsBackground = true;
            inbound.Name = "KnightVPN-Kerio-To-Wintun";

            Thread keepAlive = new Thread(delegate()
            {
                byte[] datagram = KerioUdpDataProtocol.BuildKeepAliveDatagram();
                try
                {
                    while (!stop.WaitOne(4000))
                    {
                        lock (udpSendLock)
                        {
                            if (udp.Send(datagram) == datagram.Length)
                                Interlocked.Increment(ref keepAliveSent);
                        }
                    }
                }
                catch (Exception ex)
                {
                    StoreWorkerError(errorLock, ref workerError, ex);
                    stop.Set();
                }
                finally
                {
                    Array.Clear(datagram, 0, datagram.Length);
                }
            });
            keepAlive.IsBackground = true;
            keepAlive.Name = "KnightVPN-UDP-KeepAlive";

            try
            {
                outbound.Start();
                inbound.Start();
                keepAlive.Start();
                result.ForwardingThreadsStarted = true;

                // netsh/IP Helper has already reported the address ready. Give
                // Windows a final short settle period, then retry the SAME host
                // up to three times inside this single test click.
                Thread.Sleep(800);
                RunWindowsPing(result, 3);

                Stopwatch window = Stopwatch.StartNew();
                while (window.ElapsedMilliseconds < testWindowMilliseconds && !stop.WaitOne(100))
                {
                    if (result.WindowsPingSucceeded && Volatile.Read(ref udpInjected) > 0)
                        break;
                }
            }
            finally
            {
                stop.Set();
                JoinQuiet(outbound, 2000);
                JoinQuiet(inbound, 2000);
                JoinQuiet(keepAlive, 2000);
                stop.Dispose();
            }

            result.WintunPacketsRead = wintunRead;
            result.WintunPacketsForwarded = wintunForwarded;
            result.WintunPacketsDropped = wintunDropped;
            result.TargetIcmpEchoRequestsSeen = targetEchoSeen;
            result.TargetIcmpEchoRequestsForwarded = targetEchoForwarded;
            result.Ipv4ChecksumRepairs = ipv4ChecksumRepairs;
            result.IcmpChecksumRepairs = icmpChecksumRepairs;
            result.UdpDatagramsReceived = udpReceived;
            result.UdpKeepAliveReceived = udpKeepAliveReceived;
            result.UdpDataReceived = udpDataReceived;
            result.UdpDecryptFailed = udpDecryptFailed;
            result.UdpPacketsInjected = udpInjected;
            result.InboundReplayDropped = replayDropped;
            result.PeriodicKeepAliveSent = keepAliveSent;
            result.LastOutboundSequence = outboundSequence > 1 ? outboundSequence - 1 : 0;
            result.LastInboundSequence = lastInboundSequence;

            if (workerError != null)
                throw new InvalidOperationException("Phase 7 forwarding worker failed: " + workerError.Message, workerError);
        }

        private static void RunWindowsPing(KerioPhase7WintunResult result, int maxAttempts)
        {
            result.WindowsPingAttempted = true;
            if (maxAttempts < 1) maxAttempts = 1;
            if (maxAttempts > 3) maxAttempts = 3;

            try
            {
                using (Ping ping = new Ping())
                {
                    byte[] payload = new byte[16];
                    for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(0x40 + i);
                    try
                    {
                        for (int attempt = 1; attempt <= maxAttempts; attempt++)
                        {
                            result.WindowsPingAttempts = attempt;
                            PingReply reply = ping.Send(result.PingTarget, 3000, payload, new PingOptions(64, true));
                            if (reply != null)
                            {
                                result.WindowsPingStatus = reply.Status.ToString();
                                result.WindowsPingRoundTripMilliseconds = reply.Status == IPStatus.Success ? (long?)reply.RoundtripTime : null;
                                result.WindowsPingAddress = reply.Address == null ? string.Empty : reply.Address.ToString();
                                result.WindowsPingSucceeded = reply.Status == IPStatus.Success;
                            }
                            else
                            {
                                result.WindowsPingStatus = "No reply object";
                            }

                            if (result.WindowsPingSucceeded)
                                break;

                            if (attempt < maxAttempts)
                                Thread.Sleep(450);
                        }
                    }
                    finally
                    {
                        Array.Clear(payload, 0, payload.Length);
                    }
                }
            }
            catch (Exception ex)
            {
                result.WindowsPingStatus = ex.GetType().Name + ": " + ex.Message;
            }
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
            if (thread == null || !thread.IsAlive)
                return;
            try { thread.Join(timeoutMilliseconds); }
            catch { }
        }

        private static void FillCertificate(KerioPhase7WintunResult result, X509Certificate2 certificate)
        {
            CertificateFingerprints fingerprints = certificate == null
                ? new CertificateFingerprints(string.Empty, string.Empty)
                : KerioTlsConnection.GetFingerprints(certificate);
            result.CertificateSubject = certificate == null ? string.Empty : certificate.Subject;
            result.CertificateMd5 = fingerprints.Md5;
            result.CertificateSha256 = fingerprints.Sha256;
        }
    }

    public enum KerioPhase7WintunStatus
    {
        Unknown = 0,
        Success = 1,
        ForwardingConfirmed = 2,
        Inconclusive = 3,
        AdministratorRequired = 4,
        WintunMissing = 5,
        WintunArchitectureMismatch = 6,
        WintunFailed = 7,
        AdapterConfigurationFailed = 8,
        CryptoSelfTestFailed = 9,
        AuthenticationFailed = 10,
        UnexpectedResponse = 11,
        ProtocolVersionMismatch = 12,
        ConfigRejected = 13,
        ConfigNotReceived = 14,
        UdpSecretMissing = 15,
        UdpEndpointUnavailable = 16,
        UdpRejected = 17,
        UdpNotConfirmed = 18
    }

    public sealed class KerioPhase7WintunResult
    {
        public KerioPhase7WintunResult()
        {
            ControlFrames = new List<KerioCapturedFrame>();
        }

        public string Host { get; set; }
        public int Port { get; set; }
        public string Username { get; set; }
        public int TestWindowMilliseconds { get; set; }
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
        public string AssignedVpnIp { get; set; }
        public string AssignedSubnetMask { get; set; }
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
        public string PingTarget { get; set; }
        public bool PingTargetAutoSelected { get; set; }
        public bool WindowsPingAttempted { get; set; }
        public int WindowsPingAttempts { get; set; }
        public bool WindowsPingSucceeded { get; set; }
        public string WindowsPingStatus { get; set; }
        public string WindowsPingAddress { get; set; }
        public long? WindowsPingRoundTripMilliseconds { get; set; }
        public int WintunPacketsRead { get; set; }
        public int WintunPacketsForwarded { get; set; }
        public int WintunPacketsDropped { get; set; }
        public int TargetIcmpEchoRequestsSeen { get; set; }
        public int TargetIcmpEchoRequestsForwarded { get; set; }
        public ushort LastTargetIcmpIdentifier { get; set; }
        public ushort LastTargetIcmpSequence { get; set; }
        public byte LastTargetIcmpTtl { get; set; }
        public int LastTargetIpv4Length { get; set; }
        public int Ipv4ChecksumRepairs { get; set; }
        public int IcmpChecksumRepairs { get; set; }
        public int UdpDatagramsReceived { get; set; }
        public int UdpKeepAliveReceived { get; set; }
        public int UdpDataReceived { get; set; }
        public int UdpDecryptFailed { get; set; }
        public int UdpPacketsInjected { get; set; }
        public int InboundReplayDropped { get; set; }
        public int PeriodicKeepAliveSent { get; set; }
        public uint LastOutboundSequence { get; set; }
        public uint LastInboundSequence { get; set; }
        public KerioPhase7WintunStatus Status { get; set; }
        public string Message { get; set; }

        public bool IsStrongSuccess
        {
            get { return Status == KerioPhase7WintunStatus.Success; }
        }
    }
}
