using System;
using System.Collections.Generic;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using KnightVPN.Protocol;

namespace KnightVPN.Service
{
    internal sealed class KnightVpnServiceHost
    {
        private readonly object _sync = new object();
        private readonly StringBuilder _log = new StringBuilder();
        private KnightVpnServiceStatus _status;
        private CancellationTokenSource _runnerCancellation;
        private Task _runnerTask;
        private bool _manualDisconnect;
        private string _ownerSid;

        public KnightVpnServiceHost()
        {
            _status = NewIdleStatus();
            AppendLog("KnightVPN Service 0.15.0 started.");
        }

        public KnightVpnServiceResponse Start(KnightVpnServiceConnectionOptions options, string callerSid)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(callerSid))
                    return Fail("KnightVPN Service could not determine the local client Windows identity.");
                ValidateOptions(options);
                lock (_sync)
                {
                    if (_runnerTask != null && !_runnerTask.IsCompleted)
                        return Fail("KnightVPN Service already has an active connection supervisor.");

                    if (_runnerCancellation != null)
                    {
                        try { _runnerCancellation.Dispose(); } catch { }
                        _runnerCancellation = null;
                    }

                    _manualDisconnect = false;
                    _ownerSid = callerSid ?? string.Empty;
                    _runnerCancellation = new CancellationTokenSource();
                    _status = NewIdleStatus();
                    _status.State = "Connecting";
                    _status.Message = "Starting Kerio VPN tunnel.";
                    _status.EngineRunning = true;
                    _status.ProfileName = options.ProfileName ?? string.Empty;
                    _status.ServerCount = options.Servers == null ? 0 : options.Servers.Count;
                    _status.AutoReconnect = options.AutoReconnect;
                    _status.AutomaticRekey = options.AutomaticRekey;
                    _status.OwnerSid = _ownerSid;
                    _status.UpdatedUtc = DateTime.UtcNow;

                    _log.Length = 0;
                    AppendLog("KnightVPN Phase 15 - Windows Service VPN engine");
                    AppendLog("Profile: " + EmptyAsNone(options.ProfileName));
                    AppendLog("Servers: " + BuildServerList(options.Servers));
                    AppendLog("Port: " + options.Port);
                    AppendLog("Username: " + (options.Username ?? string.Empty));
                    AppendLog("Password: ******** (received over local ACL-protected named pipe; never logged)");
                    AppendLog("Auto reconnect: " + (options.AutoReconnect ? "ENABLED" : "DISABLED"));
                    AppendLog("Automatic re-key: " + (options.AutomaticRekey ? "ENABLED" : "DISABLED"));
                    AppendLog("Engine identity: Windows Service / LocalSystem; GUI runs without Administrator elevation.");

                    CancellationToken token = _runnerCancellation.Token;
                    KnightVpnServiceConnectionOptions copy = CloneOptions(options);
                    _runnerTask = Task.Run(async delegate
                    {
                        await RunSupervisorAsync(copy, token).ConfigureAwait(false);
                    });
                    _runnerTask.ContinueWith(delegate(Task task)
                    {
                        FinalizeRunner(task);
                    }, TaskScheduler.Default);
                }
                return Ok(GetStatus());
            }
            catch (Exception ex)
            {
                return Fail(ex.GetType().Name + ": " + ex.Message);
            }
        }

        public KnightVpnServiceResponse Stop(string callerSid)
        {
            lock (_sync)
            {
                if (!CanControl(callerSid))
                    return Fail("The active KnightVPN tunnel is owned by another Windows user session.");

                if (_runnerTask == null || _runnerTask.IsCompleted || _runnerCancellation == null)
                {
                    _status.State = "Idle";
                    _status.Message = "No active tunnel.";
                    _status.EngineRunning = false;
                    _status.Connected = false;
                    _status.UpdatedUtc = DateTime.UtcNow;
                    return Ok(CloneStatus(_status));
                }

                _manualDisconnect = true;
                _status.State = "Disconnecting";
                _status.Message = "Stopping tunnel and removing Wintun/routes/DNS.";
                _status.UpdatedUtc = DateTime.UtcNow;
                AppendLog("DISCONNECT: requested by GUI user " + EmptyAsNone(callerSid) + ".");
                _runnerCancellation.Cancel();
                return Ok(CloneStatus(_status));
            }
        }

        public void StopSystem()
        {
            lock (_sync)
            {
                _manualDisconnect = true;
                if (_runnerCancellation != null)
                {
                    try { _runnerCancellation.Cancel(); } catch { }
                }
            }
        }

        public void WaitForStop(int milliseconds)
        {
            Task task;
            lock (_sync) task = _runnerTask;
            if (task == null) return;
            try { task.Wait(milliseconds); } catch { }
        }

        public KnightVpnServiceStatus GetStatus()
        {
            lock (_sync)
                return CloneStatus(_status);
        }

        public string GetLog(int offset, out int nextOffset)
        {
            lock (_sync)
            {
                int length = _log.Length;
                if (offset < 0 || offset > length) offset = 0;
                string text = _log.ToString(offset, length - offset);
                nextOffset = length;
                return text;
            }
        }

        public bool ClearLog(string callerSid)
        {
            lock (_sync)
            {
                if (!CanControl(callerSid)) return false;
                _log.Length = 0;
                return true;
            }
        }

        private async Task RunSupervisorAsync(KnightVpnServiceConnectionOptions options, CancellationToken token)
        {
            int reconnectAttempt = 0;
            int currentServerIndex = 0;
            int serversTriedInCycle = 0;
            bool hadEstablishedSession = false;

            while (!token.IsCancellationRequested)
            {
                KnightVpnServiceServerTarget target = options.Servers[currentServerIndex];
                KerioPhase12Result result = null;
                Exception failure = null;

                SetServerState("Connecting", "Connecting to " + target.Host + ".", target.Host, currentServerIndex, options.Servers.Count, false);
                AppendLog("");
                AppendLog(string.Format("SERVER-SELECT: {0}/{1} -> {2}:{3}", currentServerIndex + 1, options.Servers.Count, target.Host, options.Port));

                Action<KerioPhase12Progress> progress = delegate(KerioPhase12Progress p)
                {
                    UpdateProgress(p, target.Host, currentServerIndex, options.Servers.Count);
                };

                try
                {
                    result = await Task.Run(delegate
                    {
                        return KerioPhase12StableTunnel.Run(
                            target.Host,
                            options.Port,
                            options.Username,
                            options.Password,
                            target.Fingerprint,
                            options.HealthTarget,
                            options.DnsTestName,
                            options.AutomaticRekey,
                            token,
                            progress);
                    }).ConfigureAwait(false);
                    AppendFinalResult(result);
                }
                catch (Exception ex)
                {
                    failure = ex;
                    AppendConnectionException(ex);
                    SetLastError(ex.GetType().Name + ": " + ex.Message);
                }

                bool establishedThisAttempt = result != null && result.AuthenticationSucceeded && result.ConnectedSeconds > 0;
                if (establishedThisAttempt)
                {
                    hadEstablishedSession = true;
                    serversTriedInCycle = 0;
                    if (result.ConnectedSeconds >= 30)
                        reconnectAttempt = 0;
                }

                if (token.IsCancellationRequested || _manualDisconnect)
                    break;

                bool failoverCandidate = options.Servers.Count > 1 &&
                    ShouldFailoverToNextServer(result, failure, hadEstablishedSession);

                if (failoverCandidate)
                {
                    string previousHost = target.Host;
                    currentServerIndex = (currentServerIndex + 1) % options.Servers.Count;
                    serversTriedInCycle++;

                    if (serversTriedInCycle < options.Servers.Count)
                    {
                        string nextHost = options.Servers[currentServerIndex].Host;
                        AppendLog("SERVER-FAILOVER: " + previousHost + " is unavailable/interrupted; trying " + nextHost + " immediately.");
                        SetServerState("Reconnecting", "Server failover to " + nextHost + ".", nextHost, currentServerIndex, options.Servers.Count, false);
                        try { await Task.Delay(250, token).ConfigureAwait(false); }
                        catch (TaskCanceledException) { break; }
                        continue;
                    }

                    serversTriedInCycle = 0;
                    if (!options.AutoReconnect)
                    {
                        AppendLog("SERVER-FAILOVER: every listed server was attempted once; Auto reconnect is disabled.");
                        break;
                    }

                    reconnectAttempt++;
                    int cycleDelaySeconds = GetReconnectDelaySeconds(reconnectAttempt);
                    AppendLog("SERVER-FAILOVER: all " + options.Servers.Count + " servers were attempted; retrying the list in " + cycleDelaySeconds + " s.");
                    SetServerState("Reconnecting", "Retrying server list in " + cycleDelaySeconds + " s.", options.Servers[currentServerIndex].Host, currentServerIndex, options.Servers.Count, false);
                    try { await Task.Delay(cycleDelaySeconds * 1000, token).ConfigureAwait(false); }
                    catch (TaskCanceledException) { break; }
                    continue;
                }

                serversTriedInCycle = 0;
                if (!options.AutoReconnect || !ShouldReconnect(result, failure, hadEstablishedSession))
                    break;

                reconnectAttempt++;
                int delaySeconds = GetReconnectDelaySeconds(reconnectAttempt);
                AppendLog("");
                AppendLog("AUTO-RECONNECT: " + target.Host + " connection ended unexpectedly; retry " + reconnectAttempt + " in " + delaySeconds + " s.");
                SetServerState("Reconnecting", "Auto reconnect in " + delaySeconds + " s.", target.Host, currentServerIndex, options.Servers.Count, false);
                try { await Task.Delay(delaySeconds * 1000, token).ConfigureAwait(false); }
                catch (TaskCanceledException) { break; }
            }
        }

        private void UpdateProgress(KerioPhase12Progress progress, string host, int serverIndex, int serverCount)
        {
            if (progress == null) return;
            lock (_sync)
            {
                _status.ActiveServer = host ?? string.Empty;
                _status.ActiveServerIndex = serverIndex;
                _status.ServerCount = serverCount;
                _status.AssignedVpnIp = progress.AssignedVpnIp ?? string.Empty;
                _status.VpnSubnet = progress.VpnSubnet ?? string.Empty;
                _status.ConnectedSeconds = progress.ConnectedSeconds;
                _status.TxPackets = progress.WintunPacketsForwarded;
                _status.RxPackets = progress.UdpPacketsInjected;
                _status.RoutesApplied = progress.RoutesApplied;
                _status.DnsConfigured = progress.DnsConfigured;
                _status.ActiveCipherSlot = progress.ActiveCipherSlot;
                _status.RekeyCompleted = progress.AutomaticRekeyCompleted;
                _status.RekeyTriggered = progress.AutomaticRekeyTriggered;
                _status.TlsKeepAliveSent = progress.ControlKeepAliveSent;
                _status.TlsKeepAliveReceived = progress.ControlKeepAliveReceived;
                _status.UpdatedUtc = DateTime.UtcNow;

                if (string.Equals(progress.State, "Connected", StringComparison.OrdinalIgnoreCase))
                {
                    bool wasConnected = _status.Connected;
                    _status.State = "Connected";
                    _status.Connected = true;
                    _status.Message = string.IsNullOrWhiteSpace(progress.Message)
                        ? "Kerio VPN tunnel is connected."
                        : progress.Message;
                    if (!wasConnected && !string.IsNullOrWhiteSpace(progress.AssignedVpnIp))
                    {
                        AppendLog("");
                        AppendLog("--- CONNECTED ---");
                        AppendLog("Kerio server: " + EmptyAsNone(host));
                        AppendLog("VPN IPv4 : " + progress.AssignedVpnIp);
                        AppendLog("VPN subnet: " + EmptyAsNone(progress.VpnSubnet));
                        AppendLog("Kerio ROUTES applied: " + progress.RoutesApplied + "; skipped: " + progress.RoutesSkipped + "; failed: " + progress.RouteApplyFailed + ".");
                        AppendLog("Kerio DNS configured: " + YesNo(progress.DnsConfigured) + "; effective DNS: " + EmptyAsNone(progress.EffectiveDns1));
                    }
                }
                else if (!string.IsNullOrWhiteSpace(progress.State))
                {
                    _status.State = progress.State;
                    if (!string.IsNullOrWhiteSpace(progress.Message)) _status.Message = progress.Message;
                }
            }
        }

        private void AppendFinalResult(KerioPhase12Result result)
        {
            if (result == null)
            {
                AppendLog("ERROR: no Kerio tunnel result was returned.");
                return;
            }

            lock (_sync)
            {
                _status.Connected = false;
                _status.LastTermination = result.TerminationReason ?? string.Empty;
                _status.LastResultStatus = result.Status.ToString();
                if (result.Status != KerioPhase12Status.Disconnected && result.Status != KerioPhase12Status.Connected)
                {
                    _status.State = "Error";
                    _status.Message = !string.IsNullOrWhiteSpace(result.TerminationReason)
                        ? result.TerminationReason
                        : (result.Message ?? result.Status.ToString());
                }
                _status.UpdatedUtc = DateTime.UtcNow;
            }

            AppendLog("");
            AppendLog("--- Phase 15 service session summary ---");
            AppendLog("Status             : " + result.Status);
            AppendLog("Architecture       : " + EmptyAsNone(result.ProcessArchitecture));
            AppendLog("TLS attempts       : " + result.TlsAttemptCount);
            AppendLog("TLS protocol       : " + EmptyAsNone(result.NegotiatedTlsProtocol));
            AppendLog("Kerio server       : " + EmptyAsNone(result.Host));
            AppendLog("TCP remote         : " + EmptyAsNone(result.TcpRemoteAddress) + ":" + result.Port);
            if (!string.IsNullOrEmpty(result.CertificateSubject))
            {
                AppendLog("Certificate: " + result.CertificateSubject);
                AppendLog("MD5       : " + result.CertificateMd5);
                AppendLog("SHA-256   : " + result.CertificateSha256);
            }
            AppendLog("Authenticated      : " + YesNo(result.AuthenticationSucceeded));
            AppendLog(string.Format("Auth replies       : USER=0x{0:X2}, PASS=0x{1:X2}", result.UsernameResponseType, result.PasswordResponseType));
            if (!result.AuthenticationSucceeded && !string.IsNullOrWhiteSpace(result.PasswordResponsePayloadHex))
                AppendLog("Auth error payload : " + result.PasswordResponsePayloadHex);
            if (!string.IsNullOrWhiteSpace(result.QueryIpConfigSafeDescription))
                AppendLog("Client identity    : " + result.QueryIpConfigSafeDescription);
            AppendLog("VPN IPv4           : " + EmptyAsNone(result.AssignedVpnIp));
            AppendLog("Subnet mask        : " + EmptyAsNone(result.AssignedSubnetMask));
            AppendLog("VPN subnet         : " + EmptyAsNone(result.VpnSubnet));
            AppendLog("UDP remote         : " + EmptyAsNone(result.UdpRemoteAddress) + ":" + result.UdpRemotePort);
            AppendLog("UDP local port     : " + result.UdpLocalPort);
            AppendLog("Wintun created     : " + YesNo(result.WintunAdapterCreated));
            AppendLog("Wintun ready       : " + YesNo(result.AdapterReady));
            AppendLog("Wintun removed     : " + YesNo(result.WintunAdapterRemoved));
            AppendLog("Connected seconds  : " + result.ConnectedSeconds);
            AppendLog("Health ping        : " + (result.HealthPingSucceeded ? "SUCCESS" : EmptyAsNone(result.HealthPingStatus)));
            if (result.HealthPingRoundTripMilliseconds.HasValue)
                AppendLog("Health RTT         : " + result.HealthPingRoundTripMilliseconds.Value + " ms");

            if (result.DnsConfiguration != null)
            {
                AppendLog("DNS raw 1/2        : " + EmptyAsNone(result.DnsConfiguration.RawDns1) + " / " + EmptyAsNone(result.DnsConfiguration.RawDns2));
                AppendLog("DNS effective 1/2  : " + EmptyAsNone(result.DnsConfiguration.EffectiveDns1) + " / " + EmptyAsNone(result.DnsConfiguration.EffectiveDns2));
                AppendLog("DNS suffix         : " + EmptyAsNone(result.DnsConfiguration.DnsSuffix));
                AppendLog("DNS servers config : " + YesNo(result.DnsConfiguration.DnsServersConfigured));
                AppendLog("DNS suffix config  : " + YesNo(result.DnsConfiguration.DnsSuffixConfigured));
            }
            if (result.DirectDnsQuery != null)
            {
                AppendLog("DNS direct UDP/53  : " + (result.DirectDnsQuery.Succeeded ? "SUCCESS" : "FAILED") +
                    " via " + EmptyAsNone(result.DirectDnsQuery.Server) + " for " + EmptyAsNone(result.DirectDnsQuery.QueryName));
                AppendLog("DNS direct A       : " + JoinValues(result.DirectDnsQuery.ARecords));
            }
            if (result.SystemDnsQuery != null)
            {
                AppendLog("Windows DNS resolve: " + (result.SystemDnsQuery.Succeeded ? "SUCCESS" : "FAILED") +
                    " for " + EmptyAsNone(result.SystemDnsQuery.QueryName));
                AppendLog("Windows DNS A      : " + JoinValues(result.SystemDnsQuery.Addresses));
            }

            AppendLog("Wintun packets read: " + result.WintunPacketsRead);
            AppendLog("Wintun -> Kerio    : " + result.WintunPacketsForwarded);
            AppendLog("Wintun drop        : " + result.WintunPacketsDropped);
            AppendLog("  TX ICMP/TCP/UDP  : " + result.OutboundIcmpPackets + "/" + result.OutboundTcpPackets + "/" + result.OutboundUdpPackets);
            AppendLog("UDP datagrams RX   : " + result.UdpDatagramsReceived);
            AppendLog("UDP DATA RX        : " + result.UdpDataReceived);
            AppendLog("UDP decrypt fail   : " + result.UdpDecryptFailed);
            AppendLog("Kerio -> Wintun    : " + result.UdpPacketsInjected);
            AppendLog("  RX ICMP/TCP/UDP  : " + result.InboundIcmpPackets + "/" + result.InboundTcpPackets + "/" + result.InboundUdpPackets);
            AppendLog("Replay/old seq drop: " + result.InboundReplayDropped);
            AppendLog("Unknown cipher drop: " + result.UdpUnknownCipherSlotDrop);
            AppendLog("Last TX/RX cipher  : " + result.LastOutboundCipherSlot + "/" + result.LastInboundCipherSlot);
            AppendLog("UDP keepalive TX   : " + result.PeriodicUdpKeepAliveSent);
            AppendLog("TLS keepalive TX/RX: " + result.ControlKeepAliveSent + "/" + result.ControlKeepAliveReceived);
            AppendLog("Auth watchdog      : " + result.AuthorizationWatchdogChecks + " checks / " +
                result.AuthorizationWatchdogAllowed + " allowed / " + result.AuthorizationWatchdogDenied + " denied / " +
                result.AuthorizationWatchdogIndeterminate + " indeterminate");
            AppendLog("VPN permission lost: " + YesNo(result.AuthorizationRevokedObserved));
            AppendLog("Health watchdog    : " + result.HealthWatchdogChecks + " checks / " + result.HealthWatchdogFailures + " failed");
            AppendLog("ROUTES frames      : " + result.RoutesFramesReceived);
            AppendLog("Initial route sync : " + (result.InitialRoutesReadyBeforeConnected ? "READY" : "NOT READY") +
                "; pre-adapter=" + YesNo(result.InitialRoutesCapturedBeforeAdapter) +
                "; capture=" + result.InitialRoutesCaptureMilliseconds + " ms; ready-wait=" + result.InitialRoutesReadyWaitMilliseconds + " ms");
            if (result.Routes != null)
            {
                AppendLog("ROUTES declared    : " + result.Routes.DeclaredCount);
                AppendLog("ROUTES flags       : 0x" + result.Routes.Flags.ToString("X2"));
            }
            AppendLog("ROUTES applied     : " + result.RoutesApplied);
            AppendLog("ROUTES skipped     : " + result.RoutesSkipped);
            AppendLog("ROUTES apply failed: " + result.RouteApplyFailed);
            AppendLog("Auto re-key        : " + (result.AutomaticRekeyEnabled ? "ENABLED" : "DISABLED"));
            AppendLog("Re-key policy      : check " + (result.AutomaticRekeyCheckMilliseconds / 1000) + " s / threshold " + FormatMiB(result.AutomaticRekeyThresholdBytes));
            AppendLog("Re-key checks      : " + result.AutomaticRekeyChecks);
            AppendLog("Q_KEYCHANGE sent   : " + result.RekeyQuerySent);
            AppendLog("R_KEYCHANGE received: " + result.RekeyReplyReceived);
            AppendLog("Auto re-key done   : " + result.AutomaticRekeyCompleted);
            AppendLog("Active cipher bytes: " + FormatMiB(result.ActiveCipherTxBytes) + " TX / " + FormatMiB(result.ActiveCipherRxBytes) + " RX");
            AppendLog("Re-key failed      : " + YesNo(result.RekeyFailed));
            AppendLog("Routes removed     : " + YesNo(result.RoutesRemovedOnDisconnect));
            AppendLog("DNS cleared        : " + YesNo(result.DnsClearedOnDisconnect));
            AppendLog("Termination        : " + EmptyAsNone(result.TerminationReason));
            AppendLog("RESULT             : " + EmptyAsNone(result.Message));
        }

        private void AppendConnectionException(Exception ex)
        {
            if (ex == null) return;
            if (ex is AuthenticationException)
                AppendLog("TLS/certificate error: " + ex.Message);
            else if (ex is TimeoutException)
                AppendLog("Timeout: " + ex.Message);
            else
                AppendLog("ERROR: " + ex.GetType().Name + ": " + ex.Message);
            if (ex.InnerException != null)
                AppendLog("INNER: " + ex.InnerException.GetType().Name + ": " + ex.InnerException.Message);
        }

        private void FinalizeRunner(Task task)
        {
            lock (_sync)
            {
                if (!object.ReferenceEquals(_runnerTask, task))
                    return;

                if (task != null && task.IsFaulted && task.Exception != null)
                {
                    Exception inner = task.Exception.GetBaseException();
                    _status.State = "Error";
                    _status.Message = inner.GetType().Name + ": " + inner.Message;
                    _status.LastTermination = _status.Message;
                    AppendLog("ENGINE ERROR: " + _status.Message);
                }
                else if (_manualDisconnect)
                {
                    _status.State = "Idle";
                    _status.Message = "Disconnected by user.";
                }
                else if (!string.Equals(_status.State, "Error", StringComparison.OrdinalIgnoreCase))
                {
                    _status.State = "Idle";
                    if (string.IsNullOrWhiteSpace(_status.Message)) _status.Message = "VPN supervisor stopped.";
                }

                _status.EngineRunning = false;
                _status.Connected = false;
                _status.AssignedVpnIp = string.Empty;
                _status.VpnSubnet = string.Empty;
                _status.UpdatedUtc = DateTime.UtcNow;
                _ownerSid = string.Empty;
                _status.OwnerSid = string.Empty;

                if (_runnerCancellation != null)
                {
                    _runnerCancellation.Dispose();
                    _runnerCancellation = null;
                }
            }
        }

        private void SetServerState(string state, string message, string host, int index, int count, bool connected)
        {
            lock (_sync)
            {
                _status.State = state ?? string.Empty;
                _status.Message = message ?? string.Empty;
                _status.ActiveServer = host ?? string.Empty;
                _status.ActiveServerIndex = index;
                _status.ServerCount = count;
                _status.Connected = connected;
                _status.UpdatedUtc = DateTime.UtcNow;
            }
        }

        private void SetLastError(string message)
        {
            lock (_sync)
            {
                _status.LastTermination = message ?? string.Empty;
                _status.Connected = false;
                _status.AssignedVpnIp = string.Empty;
                _status.VpnSubnet = string.Empty;
                _status.UpdatedUtc = DateTime.UtcNow;
            }
        }

        private bool CanControl(string callerSid)
        {
            if (string.IsNullOrWhiteSpace(callerSid))
                return false;
            return string.IsNullOrWhiteSpace(_ownerSid) ||
                   string.Equals(_ownerSid, callerSid, StringComparison.OrdinalIgnoreCase);
        }

        private void AppendLog(string text)
        {
            lock (_sync)
            {
                _log.AppendLine(text ?? string.Empty);
            }
        }

        private static KnightVpnServiceResponse Ok(KnightVpnServiceStatus status)
        {
            return new KnightVpnServiceResponse { Succeeded = true, Status = status, Error = string.Empty };
        }

        private static KnightVpnServiceResponse Fail(string error)
        {
            return new KnightVpnServiceResponse { Succeeded = false, Error = error ?? "Unknown service error." };
        }

        private static KnightVpnServiceStatus NewIdleStatus()
        {
            return new KnightVpnServiceStatus
            {
                ServiceVersion = "0.15.0",
                State = "Idle",
                Message = "KnightVPN Service is ready.",
                UpdatedUtc = DateTime.UtcNow,
                ActiveServerIndex = -1
            };
        }

        private static KnightVpnServiceStatus CloneStatus(KnightVpnServiceStatus source)
        {
            if (source == null) return NewIdleStatus();
            return new KnightVpnServiceStatus
            {
                ServiceVersion = source.ServiceVersion,
                State = source.State,
                Message = source.Message,
                EngineRunning = source.EngineRunning,
                Connected = source.Connected,
                ProfileName = source.ProfileName,
                ActiveServer = source.ActiveServer,
                ActiveServerIndex = source.ActiveServerIndex,
                ServerCount = source.ServerCount,
                AssignedVpnIp = source.AssignedVpnIp,
                VpnSubnet = source.VpnSubnet,
                ConnectedSeconds = source.ConnectedSeconds,
                TxPackets = source.TxPackets,
                RxPackets = source.RxPackets,
                RoutesApplied = source.RoutesApplied,
                DnsConfigured = source.DnsConfigured,
                ActiveCipherSlot = source.ActiveCipherSlot,
                RekeyCompleted = source.RekeyCompleted,
                RekeyTriggered = source.RekeyTriggered,
                TlsKeepAliveSent = source.TlsKeepAliveSent,
                TlsKeepAliveReceived = source.TlsKeepAliveReceived,
                LastTermination = source.LastTermination,
                LastResultStatus = source.LastResultStatus,
                AutoReconnect = source.AutoReconnect,
                AutomaticRekey = source.AutomaticRekey,
                UpdatedUtc = source.UpdatedUtc,
                OwnerSid = source.OwnerSid
            };
        }

        private static KnightVpnServiceConnectionOptions CloneOptions(KnightVpnServiceConnectionOptions source)
        {
            KnightVpnServiceConnectionOptions copy = new KnightVpnServiceConnectionOptions
            {
                ProfileName = source.ProfileName,
                Port = source.Port,
                Username = source.Username,
                Password = source.Password,
                HealthTarget = source.HealthTarget,
                DnsTestName = source.DnsTestName,
                AutoReconnect = source.AutoReconnect,
                AutomaticRekey = source.AutomaticRekey
            };
            if (source.Servers != null)
            {
                for (int i = 0; i < source.Servers.Count; i++)
                {
                    KnightVpnServiceServerTarget t = source.Servers[i];
                    if (t == null) continue;
                    copy.Servers.Add(new KnightVpnServiceServerTarget { Host = t.Host, Fingerprint = t.Fingerprint });
                }
            }
            return copy;
        }

        private static void ValidateOptions(KnightVpnServiceConnectionOptions options)
        {
            if (options == null) throw new ArgumentNullException("options");
            if (options.Servers == null || options.Servers.Count == 0) throw new ArgumentException("At least one Kerio server is required.");
            if (options.Port <= 0 || options.Port > 65535) throw new ArgumentException("Kerio port is invalid.");
            if (string.IsNullOrWhiteSpace(options.Username)) throw new ArgumentException("Username is required.");
            if (string.IsNullOrEmpty(options.Password)) throw new ArgumentException("Password is required.");
            for (int i = 0; i < options.Servers.Count; i++)
            {
                KnightVpnServiceServerTarget target = options.Servers[i];
                if (target == null || string.IsNullOrWhiteSpace(target.Host)) throw new ArgumentException("Kerio server entry " + (i + 1) + " is empty.");
                if (string.IsNullOrWhiteSpace(target.Fingerprint)) throw new ArgumentException("Certificate fingerprint for Kerio server entry " + (i + 1) + " is empty.");
            }
        }

        private static bool ShouldReconnect(KerioPhase12Result result, Exception failure, bool hadEstablishedSession)
        {
            if (failure != null)
            {
                string message = failure.Message ?? string.Empty;
                if (message.IndexOf("fingerprint", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    message.IndexOf("certificate validation failed", StringComparison.OrdinalIgnoreCase) >= 0)
                    return false;
                return !(failure is ArgumentException);
            }
            if (result == null) return true;
            switch (result.Status)
            {
                case KerioPhase12Status.AuthenticationFailed: return hadEstablishedSession;
                case KerioPhase12Status.ProtocolVersionMismatch:
                case KerioPhase12Status.ConfigRejected:
                case KerioPhase12Status.AdministratorRequired:
                case KerioPhase12Status.WintunMissing:
                case KerioPhase12Status.CryptoSelfTestFailed: return false;
                case KerioPhase12Status.UnexpectedResponse: return hadEstablishedSession;
                case KerioPhase12Status.Disconnected: return false;
                default: return true;
            }
        }

        private static bool ShouldFailoverToNextServer(KerioPhase12Result result, Exception failure, bool hadEstablishedSession)
        {
            if (failure != null)
            {
                string message = failure.Message ?? string.Empty;
                if (message.IndexOf("fingerprint", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    message.IndexOf("certificate validation failed", StringComparison.OrdinalIgnoreCase) >= 0)
                    return false;
                return !(failure is ArgumentException);
            }
            if (result == null) return true;
            switch (result.Status)
            {
                case KerioPhase12Status.AuthenticationFailed:
                    return hadEstablishedSession && !result.AuthorizationRevokedObserved;
                case KerioPhase12Status.ProtocolVersionMismatch:
                case KerioPhase12Status.ConfigRejected:
                case KerioPhase12Status.AdministratorRequired:
                case KerioPhase12Status.WintunMissing:
                case KerioPhase12Status.CryptoSelfTestFailed:
                case KerioPhase12Status.Disconnected:
                    return false;
                case KerioPhase12Status.ControlConnectionClosed:
                case KerioPhase12Status.HealthCheckFailed:
                case KerioPhase12Status.WorkerError:
                case KerioPhase12Status.UnexpectedResponse:
                case KerioPhase12Status.ConfigNotReceived:
                case KerioPhase12Status.UdpEndpointUnavailable:
                case KerioPhase12Status.UdpSecretMissing:
                case KerioPhase12Status.UdpRejected:
                case KerioPhase12Status.UdpNotConfirmed:
                case KerioPhase12Status.AdapterConfigurationFailed:
                    return true;
                default:
                    return hadEstablishedSession && result.Status != KerioPhase12Status.RekeyRequired;
            }
        }

        private static int GetReconnectDelaySeconds(int attempt)
        {
            if (attempt <= 1) return 2;
            if (attempt == 2) return 5;
            if (attempt == 3) return 10;
            if (attempt == 4) return 20;
            return 30;
        }

        private static string BuildServerList(IList<KnightVpnServiceServerTarget> servers)
        {
            if (servers == null || servers.Count == 0) return "<none>";
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < servers.Count; i++)
            {
                if (i > 0) b.Append(';');
                b.Append(servers[i] == null ? string.Empty : servers[i].Host);
            }
            return b.ToString();
        }

        private static string EmptyAsNone(string value)
        {
            return string.IsNullOrEmpty(value) ? "<none>" : value;
        }

        private static string YesNo(bool value)
        {
            return value ? "YES" : "NO";
        }

        private static string JoinValues(IList<string> values)
        {
            if (values == null || values.Count == 0) return "<none>";
            StringBuilder builder = new StringBuilder();
            for (int i = 0; i < values.Count; i++)
            {
                if (i > 0) builder.Append(", ");
                builder.Append(values[i]);
            }
            return builder.ToString();
        }

        private static string FormatMiB(long bytes)
        {
            return (bytes / 1048576.0).ToString("0.00") + " MiB";
        }
    }
}
