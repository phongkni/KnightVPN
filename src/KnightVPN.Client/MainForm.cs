using System;
using System.Collections.Generic;
using System.Drawing;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using KnightVPN.Protocol;

namespace KnightVPN.Client
{
    public partial class MainForm : Form
    {
        private CancellationTokenSource _connectionCancellation;
        private Task _connectionSupervisorTask;
        private bool _connectedBlockLogged;
        private bool _closeAfterDisconnect;
        private bool _manualDisconnect;
        private string _preferredLanguage = UiLanguage.Automatic;
        private bool _enableBalloonMessages = false;
        private NotifyIcon _notifyIcon;
        private ContextMenuStrip _trayMenu;
        private ToolStripMenuItem _trayOpenItem;
        private ToolStripMenuItem _trayConnectItem;
        private ToolStripMenuItem _trayDisconnectItem;
        private ToolStripMenuItem _traySettingsItem;
        private ToolStripMenuItem _trayExitItem;
        private bool _persistentStartupAttempted;
        private KnightVpnProfileCatalog _profileCatalog;
        private string _activeProfileName;
        private bool _loadingProfile;
        private bool _startWithWindows;
        private bool _startMinimized;
        private bool _startMinimizedFromCommandLine;
        private ToolStripMenuItem _trayDiagnosticsItem;
        private ToolStripMenuItem _trayAboutItem;

        // Phase 15: the privileged VPN engine runs inside KnightVPN.Service.
        // The WinForms client is now an unprivileged controller over a local
        // ACL-protected named pipe.
        private readonly KnightVpnServiceClient _serviceClient = new KnightVpnServiceClient();
        private System.Windows.Forms.Timer _servicePollTimer;
        private bool _servicePollBusy;
        private int _serviceLogOffset;
        private bool _serviceWasConnected;
        private bool _serviceWasEngineRunning;
        private bool _exitRequested;
        private bool _closeToTrayNoticeShown;

        public MainForm() : this(false)
        {
        }

        public MainForm(bool startMinimizedFromCommandLine)
        {
            _startMinimizedFromCommandLine = startMinimizedFromCommandLine;
            InitializeComponent();
            try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            LoadProfiles();
            InitializeTray();
            InitializeServiceController();
            ApplyUiLanguage();
            lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Ready") + " - Phase 15 Service";
            lblStats.Text = UiLanguage.Text(_preferredLanguage, "Disconnected");
            btnDisconnect.Enabled = false;
            SetStatusLight(Color.Gray);
            FormClosing += MainForm_FormClosing;
            FormClosed += MainForm_FormClosed;
            Resize += MainForm_Resize;
            Shown += MainForm_Shown;
        }

        private async void btnProbe_Click(object sender, EventArgs e)
        {
            List<KnightVpnServerTarget> targets;
            int port;
            if (!ValidateServerTargets(false, out targets, out port)) return;

            SetProbeBusy(true);
            txtLog.Clear();
            AppendLog("KnightVPN Phase 15 - TLS / VERSION multi-server probe");
            AppendLog("PROBE ONLY - no username/password is sent.");
            AppendLog("Servers: " + KnightVpnServerList.NormalizeServerText(targets));
            AppendLog("Failover entries: " + targets.Count);
            lblStatus.Text = "Probing Kerio :4090...";

            int successful = 0;
            bool allVersionResponses = true;
            List<string> discoveredFingerprints = new List<string>();
            try
            {
                bool acceptAny = chkAcceptAnyCert.Checked;
                for (int i = 0; i < targets.Count; i++)
                {
                    KnightVpnServerTarget target = targets[i];
                    AppendLog("");
                    AppendLog(string.Format("--- PROBE SERVER {0}/{1}: {2}:{3} ---", i + 1, targets.Count, target.Host, port));
                    try
                    {
                        KerioProbeResult result = await Task.Run(delegate
                        {
                            return KerioProbe.Run(target.Host, port, target.Fingerprint, acceptAny, 15000);
                        });

                        AppendCertificate(result.CertificateSubject, result.CertificateMd5, result.CertificateSha256);
                        AppendLog("TX VERSION: " + result.TxHex);
                        AppendLog(string.Format("RX VERSION: type=0x{0:X2}, payload={1}", result.RxType, result.RxHex));
                        discoveredFingerprints.Add(result.CertificateSha256 ?? string.Empty);

                        if (result.IsVersionResponse)
                        {
                            successful++;
                            AppendLog("SUCCESS: Kerio VERSION negotiation works on " + target.Host + ".");
                        }
                        else
                        {
                            allVersionResponses = false;
                            AppendLog("ERROR: Server did not return the expected VERSION frame.");
                        }
                    }
                    catch (AuthenticationException ex)
                    {
                        allVersionResponses = false;
                        discoveredFingerprints.Add(string.Empty);
                        AppendLog("TLS/certificate error on " + target.Host + ": " + ex.Message);
                        AppendInnerExceptions(ex);
                    }
                    catch (TimeoutException ex)
                    {
                        allVersionResponses = false;
                        discoveredFingerprints.Add(string.Empty);
                        AppendLog("Timeout on " + target.Host + ": " + ex.Message);
                    }
                    catch (Exception ex)
                    {
                        allVersionResponses = false;
                        discoveredFingerprints.Add(string.Empty);
                        AppendLog("ERROR on " + target.Host + ": " + ex.GetType().Name + ": " + ex.Message);
                    }
                }

                if (successful == targets.Count && allVersionResponses)
                {
                    lblStatus.Text = targets.Count == 1
                        ? "4090 protocol detected"
                        : "4090 protocol detected on all " + targets.Count + " failover servers";

                    if (string.IsNullOrWhiteSpace(txtFingerprint.Text))
                    {
                        txtFingerprint.Text = KnightVpnServerList.BuildDiscoveredFingerprintText(discoveredFingerprints);
                        chkAcceptAnyCert.Checked = false;
                        SaveProfile();
                        AppendLog("SHA-256 fingerprint pin(s) copied into the profile.");
                        if (targets.Count > 1)
                            AppendLog("If the servers use different certificates, fingerprints are stored in matching ';' order.");
                    }
                }
                else
                {
                    lblStatus.Text = successful + "/" + targets.Count + " Kerio server probes succeeded";
                }
            }
            finally
            {
                SetProbeBusy(false);
            }
        }

        private async void btnConnect_Click(object sender, EventArgs e)
        {
            await ConnectViaServiceAsync();
        }

        private async Task ConnectViaServiceAsync()
        {
            if (_serviceWasEngineRunning)
                return;

            List<KnightVpnServerTarget> targets;
            int port;
            if (!ValidateServerTargets(true, out targets, out port)) return;

            string username = txtUsername.Text.Trim();
            string password = txtPassword.Text;
            string requestedTarget = txtProbeTarget.Text.Trim();
            string requestedDnsTestName = txtDnsTestName.Text.Trim();
            bool autoReconnect = chkAutoReconnect.Checked || chkPersistentConnection.Checked;
            bool automaticRekey = chkAutomaticRekey.Checked;

            if (username.Length == 0)
            {
                MessageBox.Show(this, UiLanguage.Text(_preferredLanguage, "ValidationUsername"), "KnightVPN", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                txtUsername.Focus();
                return;
            }
            if (password.Length == 0)
            {
                MessageBox.Show(this, UiLanguage.Text(_preferredLanguage, "ValidationPassword"), "KnightVPN", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                txtPassword.Focus();
                return;
            }

            txtServer.Text = KnightVpnServerList.NormalizeServerText(targets);
            SaveProfile();
            txtLog.Clear();
            _serviceLogOffset = 0;
            _serviceWasConnected = false;
            _serviceWasEngineRunning = false;
            _manualDisconnect = false;

            AppendLog("KnightVPN Phase 15 - Windows Service production client");
            AppendLog("Connection profile: " + (string.IsNullOrWhiteSpace(_activeProfileName) ? "<none>" : _activeProfileName));
            AppendLog("Server list: " + KnightVpnServerList.NormalizeServerText(targets));
            AppendLog("Failover servers: " + targets.Count + " (listed order; ';' separator)");
            AppendLog("Port: " + port);
            AppendLog("Username: " + username);
            AppendLog("Password: ******** (sent only to local KnightVPN Service over ACL-protected named pipe)");
            AppendLog("GUI privilege: standard user / asInvoker");
            AppendLog("VPN engine privilege: Windows Service / LocalSystem");
            AppendLog("Close button behavior: minimize to notification area; use Tray > Exit to quit the GUI.");

            lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Connecting");
            lblStats.Text = "Contacting KnightVPN Windows Service...";
            SetStatusLight(Color.DarkOrange);
            SetTunnelActive(true);

            try
            {
                bool serviceReady = await Task.Run(delegate
                {
                    try
                    {
                        KnightVpnServiceResponse ping = _serviceClient.Ping(1500);
                        return ping != null && ping.Succeeded;
                    }
                    catch
                    {
                        string error;
                        if (!KnightVpnServiceManager.IsInstalled())
                            return false;
                        if (!KnightVpnServiceManager.IsRunning())
                            KnightVpnServiceManager.TryStart(10000, out error);
                        try
                        {
                            KnightVpnServiceResponse retry = _serviceClient.Ping(2500);
                            return retry != null && retry.Succeeded;
                        }
                        catch { return false; }
                    }
                });

                if (!serviceReady)
                {
                    SetTunnelActive(false);
                    lblStatus.Text = "KnightVPN Service unavailable";
                    lblStats.Text = "Install/start KnightVPNService before connecting.";
                    SetStatusLight(Color.Firebrick);
                    MessageBox.Show(this,
                        "KnightVPN Windows Service is not installed or not running.\r\n\r\n" +
                        "For a source build, run Install-Service.cmd as Administrator after building Release | Any CPU.\r\n" +
                        "The normal installer configures the service automatically.",
                        "KnightVPN Service",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning);
                    return;
                }

                KnightVpnServiceConnectionOptions options = new KnightVpnServiceConnectionOptions
                {
                    ProfileName = _activeProfileName,
                    Port = port,
                    Username = username,
                    Password = password,
                    HealthTarget = requestedTarget,
                    DnsTestName = requestedDnsTestName,
                    AutoReconnect = autoReconnect,
                    AutomaticRekey = automaticRekey
                };
                for (int i = 0; i < targets.Count; i++)
                {
                    options.Servers.Add(new KnightVpnServiceServerTarget
                    {
                        Host = targets[i].Host,
                        Fingerprint = targets[i].Fingerprint
                    });
                }

                KnightVpnServiceResponse response = await Task.Run(delegate
                {
                    return _serviceClient.Connect(options, 5000);
                });

                if (response == null || !response.Succeeded)
                {
                    SetTunnelActive(false);
                    string error = response == null ? "No response from KnightVPN Service." : response.Error;
                    lblStatus.Text = "Service connection failed";
                    lblStats.Text = error;
                    SetStatusLight(Color.Firebrick);
                    AppendLog("SERVICE ERROR: " + error);
                    return;
                }

                _serviceWasEngineRunning = true;
                _servicePollTimer.Start();
                await PollServiceOnceAsync();
            }
            catch (Exception ex)
            {
                SetTunnelActive(false);
                lblStatus.Text = "KnightVPN Service error";
                lblStats.Text = ex.Message;
                SetStatusLight(Color.Firebrick);
                AppendLog("SERVICE ERROR: " + ex.GetType().Name + ": " + ex.Message);
            }
        }

        private async Task RunConnectionSupervisorAsync(
            IList<KnightVpnServerTarget> serverTargets,
            int port,
            string username,
            string password,
            string requestedTarget,
            string requestedDnsTestName,
            bool autoReconnect,
            bool automaticRekey,
            CancellationToken token)
        {
            if (serverTargets == null || serverTargets.Count == 0)
                throw new ArgumentException("At least one Kerio server is required.", "serverTargets");

            int reconnectAttempt = 0;
            int currentServerIndex = 0;
            int serversTriedInCycle = 0;
            bool hadEstablishedSession = false;

            while (!token.IsCancellationRequested)
            {
                KnightVpnServerTarget target = serverTargets[currentServerIndex];
                _connectedBlockLogged = false;
                KerioPhase12Result result = null;
                Exception failure = null;

                AppendLog("");
                AppendLog(string.Format("SERVER-SELECT: {0}/{1} -> {2}:{3}", currentServerIndex + 1, serverTargets.Count, target.Host, port));
                lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Connecting") + " " + target.Host;
                lblStats.Text = serverTargets.Count > 1
                    ? "Failover server " + (currentServerIndex + 1) + "/" + serverTargets.Count
                    : "Connecting to Kerio server...";
                SetStatusLight(Color.DarkOrange);

                Action<KerioPhase12Progress> progress = delegate(KerioPhase12Progress p)
                {
                    if (IsDisposed || Disposing) return;
                    try { BeginInvoke((MethodInvoker)delegate { UpdateProgress(p); }); }
                    catch (InvalidOperationException) { }
                };

                try
                {
                    result = await Task.Run(delegate
                    {
                        return KerioPhase12StableTunnel.Run(
                            target.Host,
                            port,
                            username,
                            password,
                            target.Fingerprint,
                            requestedTarget,
                            requestedDnsTestName,
                            automaticRekey,
                            token,
                            progress);
                    });
                    AppendFinalResult(result);
                }
                catch (Exception ex)
                {
                    failure = ex;
                    AppendConnectionException(ex);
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

                bool failoverCandidate = serverTargets.Count > 1 &&
                    ShouldFailoverToNextServer(result, failure, hadEstablishedSession);

                if (failoverCandidate)
                {
                    string previousHost = target.Host;
                    currentServerIndex = (currentServerIndex + 1) % serverTargets.Count;
                    serversTriedInCycle++;

                    if (serversTriedInCycle < serverTargets.Count)
                    {
                        string nextHost = serverTargets[currentServerIndex].Host;
                        AppendLog("SERVER-FAILOVER: " + previousHost + " is unavailable/interrupted; trying " + nextHost + " immediately.");
                        lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Reconnecting") + " " + nextHost;
                        lblStats.Text = "Server failover " + (currentServerIndex + 1) + "/" + serverTargets.Count;
                        SetStatusLight(Color.DarkOrange);
                        try { await Task.Delay(250, token); }
                        catch (TaskCanceledException) { break; }
                        continue;
                    }

                    serversTriedInCycle = 0;
                    if (!autoReconnect)
                    {
                        AppendLog("SERVER-FAILOVER: every listed server was attempted once; Auto reconnect is disabled.");
                        break;
                    }

                    reconnectAttempt++;
                    int cycleDelaySeconds = GetReconnectDelaySeconds(reconnectAttempt);
                    AppendLog("SERVER-FAILOVER: all " + serverTargets.Count + " servers were attempted; retrying the list in " + cycleDelaySeconds + " s.");
                    lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Reconnecting") + " " + cycleDelaySeconds + " s...";
                    lblStats.Text = "Retrying server list, cycle " + reconnectAttempt;
                    SetStatusLight(Color.DarkOrange);
                    ShowBalloon(UiLanguage.Text(_preferredLanguage, "BalloonReconnectTitle"), UiLanguage.Text(_preferredLanguage, "BalloonReconnectText"), ToolTipIcon.Warning);
                    try { await Task.Delay(cycleDelaySeconds * 1000, token); }
                    catch (TaskCanceledException) { break; }
                    continue;
                }

                serversTriedInCycle = 0;
                if (!autoReconnect || !ShouldReconnect(result, failure, hadEstablishedSession))
                    break;

                reconnectAttempt++;
                int delaySeconds = GetReconnectDelaySeconds(reconnectAttempt);
                AppendLog("");
                AppendLog("AUTO-RECONNECT: " + target.Host + " connection ended unexpectedly; retry " + reconnectAttempt + " in " + delaySeconds + " s.");
                lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Reconnecting") + " " + delaySeconds + " s...";
                lblStats.Text = "Auto reconnect attempt " + reconnectAttempt + " on " + target.Host;
                SetStatusLight(Color.DarkOrange);
                ShowBalloon(UiLanguage.Text(_preferredLanguage, "BalloonReconnectTitle"), UiLanguage.Text(_preferredLanguage, "BalloonReconnectText"), ToolTipIcon.Warning);

                try
                {
                    await Task.Delay(delaySeconds * 1000, token);
                }
                catch (TaskCanceledException)
                {
                    break;
                }

                if (!token.IsCancellationRequested)
                {
                    AppendLog("AUTO-RECONNECT: starting attempt " + reconnectAttempt + " on " + target.Host + "...");
                    lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Reconnecting");
                    SetStatusLight(Color.DarkOrange);
                }
            }
        }

        private async void btnDisconnect_Click(object sender, EventArgs e)
        {
            await DisconnectViaServiceAsync();
        }

        private async Task DisconnectViaServiceAsync()
        {
            _manualDisconnect = true;
            lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Disconnecting");
            lblStats.Text = "Asking KnightVPN Service to remove Wintun adapter/routes/DNS...";
            SetStatusLight(Color.DarkOrange);
            btnDisconnect.Enabled = false;

            try
            {
                KnightVpnServiceResponse response = await Task.Run(delegate
                {
                    return _serviceClient.Disconnect(3000);
                });
                if (response == null || !response.Succeeded)
                {
                    string error = response == null ? "No response from KnightVPN Service." : response.Error;
                    AppendLog("SERVICE DISCONNECT ERROR: " + error);
                    lblStats.Text = error;
                }
                _servicePollTimer.Start();
                await PollServiceOnceAsync();
            }
            catch (Exception ex)
            {
                AppendLog("SERVICE DISCONNECT ERROR: " + ex.GetType().Name + ": " + ex.Message);
                lblStats.Text = ex.Message;
            }
        }

        private void UpdateProgress(KerioPhase12Progress progress)
        {
            if (progress == null) return;

            if (string.Equals(progress.State, "Connected", StringComparison.OrdinalIgnoreCase))
            {
                lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Connected") + " - " + EmptyAsNone(progress.AssignedVpnIp);
                SetStatusLight(Color.ForestGreen);
                lblStats.Text = string.Format(
                    "Up {0}s | TX {1} RX {2} | routes {3} | DNS {4} | slot {5} | rekey {6}/{7} | TLS KA {8}/{9}",
                    progress.ConnectedSeconds,
                    progress.WintunPacketsForwarded,
                    progress.UdpPacketsInjected,
                    progress.RoutesApplied,
                    progress.DnsConfigured ? "ON" : "WARN",
                    progress.ActiveCipherSlot,
                    progress.AutomaticRekeyCompleted,
                    progress.AutomaticRekeyTriggered,
                    progress.ControlKeepAliveSent,
                    progress.ControlKeepAliveReceived);

                if (!_connectedBlockLogged && !string.IsNullOrEmpty(progress.AssignedVpnIp))
                {
                    _connectedBlockLogged = true;
                    AppendLog("");
                    AppendLog("--- CONNECTED ---");
                    AppendLog("VPN IPv4 : " + progress.AssignedVpnIp);
                    AppendLog("VPN subnet: " + EmptyAsNone(progress.VpnSubnet));
                    AppendLog("Kerio ROUTES applied: " + progress.RoutesApplied + "; skipped: " + progress.RoutesSkipped + "; failed: " + progress.RouteApplyFailed + ".");
                    AppendLog("Kerio DNS configured: " + YesNo(progress.DnsConfigured) + "; effective DNS: " + EmptyAsNone(progress.EffectiveDns1));
                    AppendLog("Automatic re-key: " + (progress.AutomaticRekeyEnabled ? "ON (32 MiB / 30 s policy)" : "OFF"));
                    ShowBalloon(UiLanguage.Text(_preferredLanguage, "BalloonConnectedTitle"), UiLanguage.Text(_preferredLanguage, "BalloonConnectedText"), ToolTipIcon.Info);
                }
            }
            else
            {
                lblStatus.Text = progress.State;
                if (progress.State != null && progress.State.IndexOf("connect", StringComparison.OrdinalIgnoreCase) >= 0)
                    SetStatusLight(Color.DarkOrange);
                if (!string.IsNullOrWhiteSpace(progress.Message))
                    lblStats.Text = progress.Message;
            }

            if (!string.IsNullOrWhiteSpace(progress.Message) &&
                (progress.Message.IndexOf("health ping", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 progress.Message.IndexOf("re-key", StringComparison.OrdinalIgnoreCase) >= 0))
                AppendLog("Health: " + progress.Message);
        }

        private void AppendFinalResult(KerioPhase12Result result)
        {
            if (result == null)
            {
                AppendLog("ERROR: no Kerio protocol-core result was returned.");
                lblStatus.Text = "Disconnected with error";
                return;
            }

            AppendLog("");
            AppendLog("--- Legacy direct-engine session summary ---");
            AppendLog("Status             : " + result.Status);
            AppendLog("Architecture       : " + EmptyAsNone(result.ProcessArchitecture));
            AppendLog("TLS attempts       : " + result.TlsAttemptCount);
            AppendLog("TLS protocol       : " + EmptyAsNone(result.NegotiatedTlsProtocol));
            AppendLog("Kerio server       : " + EmptyAsNone(result.Host));
            AppendLog("TCP remote         : " + EmptyAsNone(result.TcpRemoteAddress) + ":" + result.Port);
            if (!string.IsNullOrEmpty(result.CertificateSubject))
                AppendCertificate(result.CertificateSubject, result.CertificateMd5, result.CertificateSha256);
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
            AppendLog("TLS KA soft misses : " + result.ControlKeepAliveMissed);
            AppendLog("TLS KA max misses  : " + result.ControlKeepAliveMaxConsecutiveMisses + "/3 consecutive");
            AppendLog("TLS KA recovered   : " + result.ControlKeepAliveRecoveredAfterMiss);
            AppendLog("TLS control reader : " + (result.ControlReaderFrames > 0 || result.ControlConnectionClosed ? "ACTIVE / realtime server events" : "ACTIVE"));
            AppendLog("TLS control frames : " + result.ControlReaderFrames);
            AppendLog("Auth watchdog      : " + result.AuthorizationWatchdogChecks + " checks / " +
                result.AuthorizationWatchdogAllowed + " allowed / " +
                result.AuthorizationWatchdogDenied + " denied / " +
                result.AuthorizationWatchdogIndeterminate + " indeterminate");
            AppendLog(string.Format("Auth watchdog reply: USER=0x{0:X2}, PASS=0x{1:X2}",
                result.AuthorizationWatchdogLastUserReply,
                result.AuthorizationWatchdogLastPasswordReply));
            AppendLog("VPN permission lost: " + YesNo(result.AuthorizationRevokedObserved));
            if (!string.IsNullOrWhiteSpace(result.AuthorizationWatchdogLastDetail))
                AppendLog("Auth watchdog last : " + result.AuthorizationWatchdogLastDetail);
            AppendLog("Server disconnect  : " + YesNo(result.ServerDisconnectObserved));
            if (result.ServerErrorObserved)
            {
                AppendLog("Server ERR payload : " + EmptyAsNone(result.ServerErrorPayloadHex));
                if (!string.IsNullOrWhiteSpace(result.ServerErrorText))
                    AppendLog("Server ERR text    : " + result.ServerErrorText);
            }
            AppendLog("Health watchdog    : " + result.HealthWatchdogChecks + " checks / " + result.HealthWatchdogFailures + " failed");
            AppendLog("Watchdog last      : " + EmptyAsNone(result.HealthWatchdogLastStatus));
            AppendLog("Watchdog reconnect : " + result.HealthWatchdogReconnects);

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
            AppendLog("Last trigger TX/RX : " + FormatMiB(result.LastRekeyTriggerTxBytes) + " / " + FormatMiB(result.LastRekeyTriggerRxBytes));
            AppendLog("Active cipher bytes: " + FormatMiB(result.ActiveCipherTxBytes) + " TX / " + FormatMiB(result.ActiveCipherRxBytes) + " RX");
            if (result.RekeyValidationAttempted)
            {
                AppendLog("Last re-key slots  : " + result.RekeyOldSlot + " -> " + result.RekeyNewSlot);
                AppendLog("New-slot first RX  : " + (result.RekeyNewSlotFirstRxSequence == 0 ? "<none>" : result.RekeyNewSlotFirstRxSequence.ToString()));
                AppendLog("New-slot accepted  : " + result.RekeyNewSlotAcceptedPackets);
                AppendLog("New-slot replay drop: " + result.RekeyNewSlotReplayDropped);
            }
            if (result.PostRekeyHealthPingAttempted)
                AppendLog("Post-rekey health  : " + (result.PostRekeyHealthPingSucceeded ? "SUCCESS" : EmptyAsNone(result.PostRekeyHealthStatus)));
            AppendLog("Re-key failed      : " + YesNo(result.RekeyFailed));
            if (!string.IsNullOrWhiteSpace(result.RekeyFailureReason))
                AppendLog("Re-key error       : " + result.RekeyFailureReason);

            AppendLog("Routes removed     : " + YesNo(result.RoutesRemovedOnDisconnect));
            AppendLog("DNS cleared        : " + YesNo(result.DnsClearedOnDisconnect));
            AppendLog("Termination        : " + EmptyAsNone(result.TerminationReason));
            AppendLog("RESULT             : " + EmptyAsNone(result.Message));

            if (result.Status == KerioPhase12Status.Disconnected)
            {
                lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Disconnected");
                lblStats.Text = "Last session: " + result.ConnectedSeconds + " s, TX " + result.WintunPacketsForwarded + ", RX " + result.UdpPacketsInjected;
                SetStatusLight(Color.Gray);
                ShowBalloon(UiLanguage.Text(_preferredLanguage, "BalloonDisconnectedTitle"), UiLanguage.Text(_preferredLanguage, "BalloonDisconnectedText"), ToolTipIcon.Info);
            }
            else
            {
                lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Disconnected") + " - " + result.Status;
                lblStats.Text = EmptyAsNone(result.TerminationReason);
                SetStatusLight(Color.Firebrick);
                ShowBalloon(
                    UiLanguage.Text(_preferredLanguage, "BalloonDisconnectedTitle"),
                    string.IsNullOrWhiteSpace(result.TerminationReason)
                        ? UiLanguage.Text(_preferredLanguage, "BalloonDisconnectedText")
                        : result.TerminationReason,
                    ToolTipIcon.Warning);
            }
            UpdateTrayMenuState();
        }

        private void AppendConnectionException(Exception ex)
        {
            if (ex == null) return;
            SetStatusLight(Color.Firebrick);
            if (ex is AuthenticationException)
            {
                lblStatus.Text = "TLS / certificate error";
                AppendLog("TLS/certificate error: " + ex.Message);
                AppendInnerExceptions(ex);
            }
            else if (ex is TimeoutException)
            {
                lblStatus.Text = "Connection timeout";
                AppendLog("Timeout: " + ex.Message);
            }
            else
            {
                lblStatus.Text = "Connection failed";
                AppendLog("ERROR: " + ex.GetType().Name + ": " + ex.Message);
                if (ex.InnerException != null)
                    AppendLog("INNER: " + ex.InnerException.GetType().Name + ": " + ex.InnerException.Message);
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

            if (result == null)
                return true;

            switch (result.Status)
            {
                case KerioPhase12Status.AuthenticationFailed:
                    // A wrong password on the first manual connection must not
                    // loop forever. But after this profile has already had a
                    // working VPN session, an authentication rejection can mean
                    // the administrator temporarily removed VPN rights. Keep the
                    // persistent reconnect loop alive so it reconnects when the
                    // right is restored, like the official Kerio client.
                    return hadEstablishedSession;
                case KerioPhase12Status.ProtocolVersionMismatch:
                case KerioPhase12Status.ConfigRejected:
                case KerioPhase12Status.AdministratorRequired:
                case KerioPhase12Status.WintunMissing:
                case KerioPhase12Status.CryptoSelfTestFailed:
                    return false;
                case KerioPhase12Status.UnexpectedResponse:
                    return hadEstablishedSession;
                case KerioPhase12Status.Disconnected:
                    return false;
                default:
                    return true;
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

            if (result == null)
                return true;

            switch (result.Status)
            {
                case KerioPhase12Status.AuthenticationFailed:
                    // Never use another gateway to bypass an explicit permission
                    // revocation detected on an established tunnel. But if this
                    // is a later failover candidate and the same credentials were
                    // already proven by a working session, move on to the next
                    // listed gateway instead of getting stuck on one rejecting node.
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

        private void LoadProfiles()
        {
            _profileCatalog = KnightVpnProfileStore.LoadCatalog();
            if (_profileCatalog == null)
                _profileCatalog = new KnightVpnProfileCatalog();

            _preferredLanguage = UiLanguage.Normalize(_profileCatalog.AppSettings.PreferredLanguage);
            _enableBalloonMessages = _profileCatalog.AppSettings.EnableBalloonMessages;
            _startWithWindows = _profileCatalog.AppSettings.StartWithWindows;
            try
            {
                bool actualStartup = WindowsStartupManager.IsEnabled();
                if (actualStartup != _startWithWindows) _startWithWindows = actualStartup;
            }
            catch { }
            _startMinimized = _startWithWindows && _profileCatalog.AppSettings.StartMinimized;

            KnightVpnProfile selected = _profileCatalog.SelectedProfile;
            if (selected == null)
            {
                selected = KnightVpnProfileStore.CreateDefault("Default");
                _profileCatalog.Profiles.Add(selected);
                _profileCatalog.AppSettings.SelectedProfileName = selected.Name;
            }

            _activeProfileName = selected.Name;
            PopulateProfileCombo(selected.Name);
            LoadProfileIntoUi(selected);
        }

        private void PopulateProfileCombo(string selectedName)
        {
            _loadingProfile = true;
            try
            {
                cboConnection.Items.Clear();
                if (_profileCatalog != null)
                {
                    for (int i = 0; i < _profileCatalog.Profiles.Count; i++)
                    {
                        KnightVpnProfile profile = _profileCatalog.Profiles[i];
                        if (profile != null) cboConnection.Items.Add(profile.Name);
                    }
                }

                int selectedIndex = -1;
                for (int i = 0; i < cboConnection.Items.Count; i++)
                {
                    if (string.Equals(Convert.ToString(cboConnection.Items[i]), selectedName, StringComparison.OrdinalIgnoreCase))
                    {
                        selectedIndex = i;
                        break;
                    }
                }
                if (selectedIndex < 0 && cboConnection.Items.Count > 0) selectedIndex = 0;
                cboConnection.SelectedIndex = selectedIndex;
                btnDeleteConnection.Enabled = _profileCatalog != null && _profileCatalog.Profiles.Count > 1;
            }
            finally
            {
                _loadingProfile = false;
            }
        }

        private void LoadProfileIntoUi(KnightVpnProfile profile)
        {
            if (profile == null) return;
            _loadingProfile = true;
            try
            {
                _activeProfileName = profile.Name;
                txtServer.Text = string.IsNullOrWhiteSpace(profile.Server) ? "hcm-fw01.knight.com.vn" : profile.Server;
                txtPort.Text = (profile.Port <= 0 ? 4090 : profile.Port).ToString();
                txtUsername.Text = profile.Username ?? string.Empty;
                txtFingerprint.Text = profile.Fingerprint ?? string.Empty;
                txtProbeTarget.Text = profile.HealthTarget ?? string.Empty;
                txtDnsTestName.Text = profile.DnsTestName ?? string.Empty;
                chkSavePassword.Checked = profile.SavePassword;
                chkAutoReconnect.Checked = profile.AutoReconnect;
                chkAutomaticRekey.Checked = profile.AutomaticRekey;
                chkPersistentConnection.Checked = profile.PersistentConnection;
                txtPassword.Text = profile.SavePassword ? (profile.Password ?? string.Empty) : string.Empty;
                chkAcceptAnyCert.Checked = string.IsNullOrWhiteSpace(txtFingerprint.Text);
                if (_profileCatalog != null)
                    _profileCatalog.AppSettings.SelectedProfileName = profile.Name;
            }
            finally
            {
                _loadingProfile = false;
            }
        }

        private KnightVpnProfile CaptureProfileFromUi(string name)
        {
            int port;
            if (!int.TryParse(txtPort.Text.Trim(), out port) || port < 1 || port > 65535) port = 4090;
            return new KnightVpnProfile
            {
                Name = string.IsNullOrWhiteSpace(name) ? "Default" : name,
                Server = txtServer.Text.Trim(),
                Port = port,
                Username = txtUsername.Text.Trim(),
                Fingerprint = txtFingerprint.Text.Trim(),
                HealthTarget = txtProbeTarget.Text.Trim(),
                DnsTestName = txtDnsTestName.Text.Trim(),
                SavePassword = chkSavePassword.Checked,
                Password = chkSavePassword.Checked ? txtPassword.Text : string.Empty,
                AutoReconnect = chkAutoReconnect.Checked,
                AutomaticRekey = chkAutomaticRekey.Checked,
                PersistentConnection = chkPersistentConnection.Checked
            };
        }

        private void SaveProfile()
        {
            try
            {
                if (_profileCatalog == null)
                    _profileCatalog = KnightVpnProfileStore.LoadCatalog();

                if (!_loadingProfile && !string.IsNullOrWhiteSpace(_activeProfileName))
                {
                    KnightVpnProfile current = _profileCatalog.Find(_activeProfileName);
                    KnightVpnProfile captured = CaptureProfileFromUi(_activeProfileName);
                    if (current == null)
                    {
                        _profileCatalog.Profiles.Add(captured);
                    }
                    else
                    {
                        int index = _profileCatalog.Profiles.IndexOf(current);
                        if (index >= 0) _profileCatalog.Profiles[index] = captured;
                    }
                }

                _profileCatalog.AppSettings.SelectedProfileName = string.IsNullOrWhiteSpace(_activeProfileName)
                    ? (_profileCatalog.SelectedProfile == null ? string.Empty : _profileCatalog.SelectedProfile.Name)
                    : _activeProfileName;
                _profileCatalog.AppSettings.PreferredLanguage = UiLanguage.Normalize(_preferredLanguage);
                _profileCatalog.AppSettings.EnableBalloonMessages = _enableBalloonMessages;
                _profileCatalog.AppSettings.StartWithWindows = _startWithWindows;
                _profileCatalog.AppSettings.StartMinimized = _startMinimized;
                KnightVpnProfileStore.SaveCatalog(_profileCatalog);
            }
            catch (Exception ex)
            {
                if (txtLog != null)
                    AppendLog("PROFILE WARNING: " + ex.GetType().Name + ": " + ex.Message);
            }
        }

        private void cboConnection_SelectedIndexChanged(object sender, EventArgs e)
        {
            if (_loadingProfile || _profileCatalog == null || cboConnection.SelectedItem == null)
                return;
            if ((_connectionSupervisorTask != null && !_connectionSupervisorTask.IsCompleted) || _serviceWasEngineRunning)
                return;

            string selectedName = Convert.ToString(cboConnection.SelectedItem);
            if (string.Equals(selectedName, _activeProfileName, StringComparison.OrdinalIgnoreCase))
                return;

            SaveProfile();
            KnightVpnProfile selected = _profileCatalog.Find(selectedName);
            if (selected == null) return;
            _activeProfileName = selected.Name;
            _profileCatalog.AppSettings.SelectedProfileName = selected.Name;
            LoadProfileIntoUi(selected);
            SaveProfile();
        }

        private void btnNewConnection_Click(object sender, EventArgs e)
        {
            if ((_connectionSupervisorTask != null && !_connectionSupervisorTask.IsCompleted) || _serviceWasEngineRunning) return;
            SaveProfile();
            using (ProfileNameForm dialog = new ProfileNameForm(_preferredLanguage, UiLanguage.Text(_preferredLanguage, "NewConnection"), string.Empty))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                string name = KnightVpnProfileStore.MakeUniqueName(_profileCatalog, dialog.ProfileName, null);
                KnightVpnProfile source = _profileCatalog.Find(_activeProfileName);
                KnightVpnProfile created = KnightVpnProfileStore.Clone(source, name);
                created.Username = string.Empty;
                created.SavePassword = false;
                created.Password = string.Empty;
                created.PersistentConnection = false;
                _profileCatalog.Profiles.Add(created);
                _profileCatalog.AppSettings.SelectedProfileName = created.Name;
                _activeProfileName = created.Name;
                PopulateProfileCombo(created.Name);
                LoadProfileIntoUi(created);
                SaveProfile();
            }
        }

        private void btnRenameConnection_Click(object sender, EventArgs e)
        {
            if ((_connectionSupervisorTask != null && !_connectionSupervisorTask.IsCompleted) || _serviceWasEngineRunning) return;
            KnightVpnProfile current = _profileCatalog == null ? null : _profileCatalog.Find(_activeProfileName);
            if (current == null) return;
            SaveProfile();
            using (ProfileNameForm dialog = new ProfileNameForm(_preferredLanguage, UiLanguage.Text(_preferredLanguage, "RenameConnection"), current.Name))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                string name = KnightVpnProfileStore.MakeUniqueName(_profileCatalog, dialog.ProfileName, current.Name);
                current = _profileCatalog.Find(_activeProfileName);
                if (current == null) return;
                current.Name = name;
                _activeProfileName = name;
                _profileCatalog.AppSettings.SelectedProfileName = name;
                PopulateProfileCombo(name);
                SaveProfile();
            }
        }

        private void btnDeleteConnection_Click(object sender, EventArgs e)
        {
            if ((_connectionSupervisorTask != null && !_connectionSupervisorTask.IsCompleted) || _serviceWasEngineRunning) return;
            if (_profileCatalog == null || _profileCatalog.Profiles.Count <= 1)
            {
                MessageBox.Show(this, UiLanguage.Text(_preferredLanguage, "CannotDeleteLastProfile"), "KnightVPN", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            DialogResult answer = MessageBox.Show(this,
                UiLanguage.Text(_preferredLanguage, "DeleteConnectionConfirm"),
                "KnightVPN",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            if (answer != DialogResult.Yes) return;

            KnightVpnProfile current = _profileCatalog.Find(_activeProfileName);
            if (current != null) _profileCatalog.Profiles.Remove(current);
            KnightVpnProfile next = _profileCatalog.Profiles[0];
            _activeProfileName = next.Name;
            _profileCatalog.AppSettings.SelectedProfileName = next.Name;
            PopulateProfileCombo(next.Name);
            LoadProfileIntoUi(next);
            SaveProfile();
        }

        private bool ValidateServerTargets(bool requireFingerprints, out List<KnightVpnServerTarget> targets, out int port)
        {
            targets = null;
            port = 0;

            if (!int.TryParse(txtPort.Text.Trim(), out port) || port < 1 || port > 65535)
            {
                MessageBox.Show(this, UiLanguage.Text(_preferredLanguage, "ValidationPort"), "KnightVPN", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }

            string error;
            if (!KnightVpnServerList.TryBuild(txtServer.Text, txtFingerprint.Text, requireFingerprints, out targets, out error))
            {
                if (string.IsNullOrWhiteSpace(txtServer.Text))
                    error = UiLanguage.Text(_preferredLanguage, "ValidationServer");
                else if (requireFingerprints && !string.IsNullOrWhiteSpace(error) && error.IndexOf("fingerprint", StringComparison.OrdinalIgnoreCase) >= 0)
                    error += "\r\n\r\n" + UiLanguage.Text(_preferredLanguage, "ValidationFingerprint");

                MessageBox.Show(this, error ?? UiLanguage.Text(_preferredLanguage, "ValidationServer"), "KnightVPN", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }

            txtServer.Text = KnightVpnServerList.NormalizeServerText(targets);
            return true;
        }

        private void btnCopyLog_Click(object sender, EventArgs e)
        {
            if (txtLog.TextLength > 0) Clipboard.SetText(txtLog.Text);
        }

        private void InitializeServiceController()
        {
            _servicePollTimer = new System.Windows.Forms.Timer();
            _servicePollTimer.Interval = 900;
            _servicePollTimer.Tick += async delegate
            {
                await PollServiceOnceAsync();
            };
        }

        private async Task PollServiceOnceAsync()
        {
            if (_servicePollBusy || IsDisposed || Disposing)
                return;

            _servicePollBusy = true;
            try
            {
                int offset = _serviceLogOffset;
                KnightVpnServiceResponse response = await Task.Run(delegate
                {
                    return _serviceClient.GetLog(offset, 1800);
                });

                if (response == null || !response.Succeeded)
                {
                    string error = response == null ? "No response from KnightVPN Service." : response.Error;
                    ApplyServiceUnavailable(error);
                    return;
                }

                if (!string.IsNullOrEmpty(response.LogText))
                {
                    txtLog.AppendText(response.LogText);
                    txtLog.SelectionStart = txtLog.TextLength;
                    txtLog.ScrollToCaret();
                }
                _serviceLogOffset = response.NextLogOffset;
                ApplyServiceStatus(response.Status);
            }
            catch (TimeoutException ex)
            {
                ApplyServiceUnavailable(ex.Message);
            }
            catch (System.IO.IOException ex)
            {
                ApplyServiceUnavailable(ex.Message);
            }
            catch (Exception ex)
            {
                ApplyServiceUnavailable(ex.GetType().Name + ": " + ex.Message);
            }
            finally
            {
                _servicePollBusy = false;
            }
        }

        private void ApplyServiceStatus(KnightVpnServiceStatus status)
        {
            if (status == null)
                return;

            bool wasConnected = _serviceWasConnected;
            bool wasRunning = _serviceWasEngineRunning;
            _serviceWasConnected = status.Connected;
            _serviceWasEngineRunning = status.EngineRunning;

            if (status.EngineRunning)
            {
                SetTunnelActive(true);
                if (status.Connected)
                {
                    lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Connected") + " - " + EmptyAsNone(status.AssignedVpnIp);
                    SetStatusLight(Color.ForestGreen);
                    lblStats.Text = string.Format(
                        "Up {0}s | {1} | TX {2} RX {3} | routes {4} | DNS {5} | slot {6} | rekey {7}/{8} | TLS KA {9}/{10}",
                        status.ConnectedSeconds,
                        EmptyAsNone(status.ActiveServer),
                        status.TxPackets,
                        status.RxPackets,
                        status.RoutesApplied,
                        status.DnsConfigured ? "ON" : "WARN",
                        status.ActiveCipherSlot,
                        status.RekeyCompleted,
                        status.RekeyTriggered,
                        status.TlsKeepAliveSent,
                        status.TlsKeepAliveReceived);
                }
                else
                {
                    lblStatus.Text = string.IsNullOrWhiteSpace(status.State) ? UiLanguage.Text(_preferredLanguage, "Connecting") : status.State;
                    lblStats.Text = string.IsNullOrWhiteSpace(status.Message) ? "KnightVPN Service is reconnecting." : status.Message;
                    SetStatusLight(Color.DarkOrange);
                }
            }
            else
            {
                SetTunnelActive(false);
                if (string.Equals(status.State, "Error", StringComparison.OrdinalIgnoreCase))
                {
                    lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Disconnected") + " - Error";
                    lblStats.Text = string.IsNullOrWhiteSpace(status.LastTermination) ? status.Message : status.LastTermination;
                    SetStatusLight(Color.Firebrick);
                }
                else
                {
                    lblStatus.Text = UiLanguage.Text(_preferredLanguage, "Disconnected");
                    lblStats.Text = string.IsNullOrWhiteSpace(status.Message) ? "KnightVPN Service is idle." : status.Message;
                    SetStatusLight(Color.Gray);
                }
            }

            if (!wasConnected && status.Connected)
            {
                ShowBalloon(UiLanguage.Text(_preferredLanguage, "BalloonConnectedTitle"), UiLanguage.Text(_preferredLanguage, "BalloonConnectedText"), ToolTipIcon.Info);
            }
            else if (wasConnected && !status.Connected)
            {
                if (status.EngineRunning)
                    ShowBalloon(UiLanguage.Text(_preferredLanguage, "BalloonReconnectTitle"), UiLanguage.Text(_preferredLanguage, "BalloonReconnectText"), ToolTipIcon.Warning);
                else
                    ShowBalloon(UiLanguage.Text(_preferredLanguage, "BalloonDisconnectedTitle"), UiLanguage.Text(_preferredLanguage, "BalloonDisconnectedText"), ToolTipIcon.Info);
            }

            if (status.EngineRunning)
                _servicePollTimer.Start();
            else if (!_exitRequested)
                _servicePollTimer.Stop();

            UpdateTrayMenuState();
        }

        private void ApplyServiceUnavailable(string error)
        {
            lblStatus.Text = "KnightVPN Service unavailable";
            lblStats.Text = string.IsNullOrWhiteSpace(error) ? "Windows Service is not responding." : error;
            SetStatusLight(Color.Firebrick);

            if (_serviceWasEngineRunning)
            {
                // Keep polling so Service Recovery can reattach the UI, but do
                // not claim that the last known Connected state is healthy.
                SetTunnelActive(true);
                btnDisconnect.Enabled = false;
                if (_servicePollTimer != null) _servicePollTimer.Start();
            }
            else
            {
                SetTunnelActive(false);
                if (_servicePollTimer != null) _servicePollTimer.Stop();
            }
        }

        private void SetProbeBusy(bool busy)
        {
            if ((_connectionSupervisorTask != null && !_connectionSupervisorTask.IsCompleted) || _serviceWasEngineRunning) return;
            btnProbe.Enabled = !busy;
            btnConnect.Enabled = !busy;
            cboConnection.Enabled = !busy;
            btnNewConnection.Enabled = !busy;
            btnRenameConnection.Enabled = !busy;
            btnDeleteConnection.Enabled = !busy && _profileCatalog != null && _profileCatalog.Profiles.Count > 1;
            txtServer.Enabled = !busy;
            txtPort.Enabled = !busy;
            txtUsername.Enabled = !busy;
            txtPassword.Enabled = !busy;
            txtFingerprint.Enabled = !busy;
            txtProbeTarget.Enabled = !busy;
            txtDnsTestName.Enabled = !busy;
            chkSavePassword.Enabled = !busy;
            chkPersistentConnection.Enabled = !busy;
            chkAutoReconnect.Enabled = !busy;
            chkAutomaticRekey.Enabled = !busy;
            chkAcceptAnyCert.Enabled = !busy;
            UseWaitCursor = busy;
            UpdateTrayMenuState();
        }

        private void SetTunnelActive(bool active)
        {
            btnProbe.Enabled = !active;
            btnConnect.Enabled = !active;
            btnDisconnect.Enabled = active;
            cboConnection.Enabled = !active;
            btnNewConnection.Enabled = !active;
            btnRenameConnection.Enabled = !active;
            btnDeleteConnection.Enabled = !active && _profileCatalog != null && _profileCatalog.Profiles.Count > 1;
            txtServer.Enabled = !active;
            txtPort.Enabled = !active;
            txtUsername.Enabled = !active;
            txtPassword.Enabled = !active;
            txtFingerprint.Enabled = !active;
            txtProbeTarget.Enabled = !active;
            txtDnsTestName.Enabled = !active;
            chkSavePassword.Enabled = !active;
            chkPersistentConnection.Enabled = !active;
            chkAutoReconnect.Enabled = !active;
            chkAutomaticRekey.Enabled = !active;
            chkAcceptAnyCert.Enabled = !active;
            UseWaitCursor = false;
            UpdateTrayMenuState();
        }

        private void MainForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            SaveProfile();

            // Phase 15: clicking the window X is the same as minimizing the
            // official VPN client to the notification area. The VPN engine is
            // owned by the Windows Service and continues running. Only the
            // explicit Tray > Exit command terminates the GUI.
            if (e.CloseReason == CloseReason.UserClosing && !_exitRequested)
            {
                e.Cancel = true;
                HideToTray();
                return;
            }
        }

        private void HideToTray()
        {
            Hide();
            ShowInTaskbar = false;
            if (!_closeToTrayNoticeShown)
            {
                _closeToTrayNoticeShown = true;
                ShowBalloon(UiLanguage.Text(_preferredLanguage, "BalloonMinimizedTitle"), UiLanguage.Text(_preferredLanguage, "BalloonMinimizedText"), ToolTipIcon.Info);
            }
        }

        private void btnSettings_Click(object sender, EventArgs e)
        {
            using (SettingsForm dialog = new SettingsForm(
                _preferredLanguage,
                _preferredLanguage,
                _enableBalloonMessages,
                _startWithWindows,
                _startMinimized))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;

                bool oldStartup = _startWithWindows;
                try
                {
                    if (dialog.StartWithWindows)
                        WindowsStartupManager.SetEnabled(true, dialog.StartMinimized);
                    else if (oldStartup || WindowsStartupManager.IsEnabled())
                        WindowsStartupManager.SetEnabled(false, false);
                    _startWithWindows = dialog.StartWithWindows;
                    _startMinimized = _startWithWindows && dialog.StartMinimized;
                }
                catch (Exception ex)
                {
                    _startWithWindows = oldStartup;
                    MessageBox.Show(this,
                        UiLanguage.Text(_preferredLanguage, "StartupTaskError") + Environment.NewLine + Environment.NewLine + ex.Message,
                        "KnightVPN",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning);
                    AppendLog("STARTUP WARNING: " + ex.GetType().Name + ": " + ex.Message);
                }

                _preferredLanguage = UiLanguage.Normalize(dialog.PreferredLanguage);
                _enableBalloonMessages = dialog.EnableBalloonMessages;
                SaveProfile();
                ApplyUiLanguage();
                AppendLog("SETTINGS: preferred language=" + _preferredLanguage +
                          "; balloon messages=" + (_enableBalloonMessages ? "ON" : "OFF") +
                          "; start with Windows=" + (_startWithWindows ? "ON" : "OFF") +
                          "; start minimized=" + (_startMinimized ? "ON" : "OFF") + ".");
            }
        }

        private void btnDiagnostics_Click(object sender, EventArgs e)
        {
            using (DiagnosticsForm dialog = new DiagnosticsForm(_preferredLanguage, delegate { return txtLog.Text; }))
                dialog.ShowDialog(this);
        }

        private void btnAbout_Click(object sender, EventArgs e)
        {
            using (AboutForm dialog = new AboutForm(_preferredLanguage))
                dialog.ShowDialog(this);
        }

        private void ApplyUiLanguage()
        {
            Text = UiLanguage.Text(_preferredLanguage, "MainWindowTitle");
            lblTitle.Text = UiLanguage.Text(_preferredLanguage, "MainTitle");
            lblConnection.Text = UiLanguage.Text(_preferredLanguage, "Connection");
            btnNewConnection.Text = UiLanguage.Text(_preferredLanguage, "NewConnection");
            btnRenameConnection.Text = UiLanguage.Text(_preferredLanguage, "RenameConnection");
            btnDeleteConnection.Text = UiLanguage.Text(_preferredLanguage, "DeleteConnection");
            lblServer.Text = UiLanguage.Text(_preferredLanguage, "Server");
            lblPort.Text = UiLanguage.Text(_preferredLanguage, "Port");
            lblUsername.Text = UiLanguage.Text(_preferredLanguage, "Username");
            lblPassword.Text = UiLanguage.Text(_preferredLanguage, "Password");
            lblFingerprint.Text = UiLanguage.Text(_preferredLanguage, "Fingerprint");
            lblProbeTarget.Text = UiLanguage.Text(_preferredLanguage, "HealthTarget");
            lblDnsTestName.Text = UiLanguage.Text(_preferredLanguage, "DnsTestName");
            chkSavePassword.Text = UiLanguage.Text(_preferredLanguage, "SavePassword");
            chkPersistentConnection.Text = UiLanguage.Text(_preferredLanguage, "PersistentConnection");
            chkAutoReconnect.Text = UiLanguage.Text(_preferredLanguage, "AutoReconnect");
            chkAutomaticRekey.Text = UiLanguage.Text(_preferredLanguage, "AutomaticRekey");
            chkAcceptAnyCert.Text = UiLanguage.Text(_preferredLanguage, "AllowUntrustedProbe");
            btnProbe.Text = UiLanguage.Text(_preferredLanguage, "Probe");
            btnConnect.Text = UiLanguage.Text(_preferredLanguage, "Connect");
            btnDisconnect.Text = UiLanguage.Text(_preferredLanguage, "Disconnect");
            btnSettings.Text = UiLanguage.Text(_preferredLanguage, "Settings");
            btnCopyLog.Text = UiLanguage.Text(_preferredLanguage, "CopyLog");
            btnDiagnostics.Text = UiLanguage.Text(_preferredLanguage, "Diagnostics");
            btnAbout.Text = UiLanguage.Text(_preferredLanguage, "About");
            lblNote.Text = UiLanguage.Text(_preferredLanguage, "Note");

            if (_trayOpenItem != null) _trayOpenItem.Text = UiLanguage.Text(_preferredLanguage, "TrayOpen");
            if (_trayConnectItem != null) _trayConnectItem.Text = UiLanguage.Text(_preferredLanguage, "TrayConnect");
            if (_trayDisconnectItem != null) _trayDisconnectItem.Text = UiLanguage.Text(_preferredLanguage, "TrayDisconnect");
            if (_traySettingsItem != null) _traySettingsItem.Text = UiLanguage.Text(_preferredLanguage, "TraySettings");
            if (_trayDiagnosticsItem != null) _trayDiagnosticsItem.Text = UiLanguage.Text(_preferredLanguage, "TrayDiagnostics");
            if (_trayAboutItem != null) _trayAboutItem.Text = UiLanguage.Text(_preferredLanguage, "TrayAbout");
            if (_trayExitItem != null) _trayExitItem.Text = UiLanguage.Text(_preferredLanguage, "TrayExit");
        }

        private void InitializeTray()
        {
            _trayMenu = new ContextMenuStrip();
            _trayOpenItem = new ToolStripMenuItem();
            _trayConnectItem = new ToolStripMenuItem();
            _trayDisconnectItem = new ToolStripMenuItem();
            _traySettingsItem = new ToolStripMenuItem();
            _trayDiagnosticsItem = new ToolStripMenuItem();
            _trayAboutItem = new ToolStripMenuItem();
            _trayExitItem = new ToolStripMenuItem();

            _trayOpenItem.Click += delegate { ShowMainWindow(); };
            _trayConnectItem.Click += delegate
            {
                ShowMainWindow();
                if (btnConnect.Enabled) btnConnect.PerformClick();
            };
            _trayDisconnectItem.Click += delegate
            {
                if (btnDisconnect.Enabled) btnDisconnect.PerformClick();
            };
            _traySettingsItem.Click += delegate
            {
                ShowMainWindow();
                btnSettings.PerformClick();
            };
            _trayDiagnosticsItem.Click += delegate
            {
                ShowMainWindow();
                btnDiagnostics.PerformClick();
            };
            _trayAboutItem.Click += delegate
            {
                ShowMainWindow();
                btnAbout.PerformClick();
            };
            _trayExitItem.Click += async delegate
            {
                _exitRequested = true;
                try
                {
                    if (_serviceWasEngineRunning)
                        await Task.Run(delegate { return _serviceClient.Disconnect(2500); });
                }
                catch { }
                Close();
            };

            _trayMenu.Items.Add(_trayOpenItem);
            _trayMenu.Items.Add(new ToolStripSeparator());
            _trayMenu.Items.Add(_trayConnectItem);
            _trayMenu.Items.Add(_trayDisconnectItem);
            _trayMenu.Items.Add(new ToolStripSeparator());
            _trayMenu.Items.Add(_traySettingsItem);
            _trayMenu.Items.Add(_trayDiagnosticsItem);
            _trayMenu.Items.Add(_trayAboutItem);
            _trayMenu.Items.Add(new ToolStripSeparator());
            _trayMenu.Items.Add(_trayExitItem);

            _notifyIcon = new NotifyIcon();
            _notifyIcon.Icon = Icon ?? SystemIcons.Shield;
            _notifyIcon.Text = "KnightVPN Client";
            _notifyIcon.ContextMenuStrip = _trayMenu;
            _notifyIcon.Visible = true;
            _notifyIcon.DoubleClick += delegate { ShowMainWindow(); };
            UpdateTrayMenuState();
        }

        private void UpdateTrayMenuState()
        {
            if (_trayConnectItem == null) return;
            _trayConnectItem.Enabled = btnConnect.Enabled;
            _trayDisconnectItem.Enabled = btnDisconnect.Enabled;
        }

        private void ShowBalloon(string title, string text, ToolTipIcon icon)
        {
            if (!_enableBalloonMessages)
                return;
            try
            {
                // Windows 10/11 can silently suppress the legacy shell balloon
                // for elevated/unpackaged Win32 apps. Use a reliable no-activate
                // Kerio-style popup near the notification area instead.
                BalloonNotificationForm.ShowPopup(Icon, title ?? "KnightVPN", text ?? string.Empty, icon);
            }
            catch
            {
                // Last-resort fallback to the shell NotifyIcon API.
                try
                {
                    if (_notifyIcon == null || !_notifyIcon.Visible) return;
                    _notifyIcon.BalloonTipTitle = title ?? "KnightVPN";
                    _notifyIcon.BalloonTipText = text ?? string.Empty;
                    _notifyIcon.BalloonTipIcon = icon;
                    _notifyIcon.ShowBalloonTip(3500);
                }
                catch { }
            }
        }

        private void ShowMainWindow()
        {
            if (!Visible) Show();
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            ShowInTaskbar = true;
            Activate();
            BringToFront();
        }

        private void MainForm_Resize(object sender, EventArgs e)
        {
            if (WindowState != FormWindowState.Minimized)
                return;
            HideToTray();
        }

        private async void MainForm_Shown(object sender, EventArgs e)
        {
            if (_startMinimizedFromCommandLine)
            {
                BeginInvoke((MethodInvoker)delegate
                {
                    if (IsDisposed || Disposing) return;
                    Hide();
                    ShowInTaskbar = false;
                });
            }

            // If the Service already owns a tunnel (for example the GUI was
            // closed and reopened), attach to it instead of starting a second
            // VPN session.
            try
            {
                _servicePollTimer.Start();
                await PollServiceOnceAsync();
            }
            catch { }

            if (_serviceWasEngineRunning)
                return;

            if (_persistentStartupAttempted || !chkPersistentConnection.Checked)
                return;

            _persistentStartupAttempted = true;
            await Task.Delay(450);
            if (IsDisposed || Disposing || _connectionSupervisorTask != null || _serviceWasEngineRunning)
                return;

            if (chkSavePassword.Checked && txtPassword.TextLength > 0 && !string.IsNullOrWhiteSpace(txtFingerprint.Text) && !string.IsNullOrWhiteSpace(txtUsername.Text))
            {
                AppendLog("PERSISTENT: auto-connect requested at application startup for profile '" + _activeProfileName + "'.");
                btnConnect.PerformClick();
            }
            else
            {
                string message = UiLanguage.Text(_preferredLanguage, "PersistentNeedsPassword");
                lblStats.Text = message;
                ShowBalloon("KnightVPN", message, ToolTipIcon.Warning);
            }
        }

        private void MainForm_FormClosed(object sender, FormClosedEventArgs e)
        {
            if (_servicePollTimer != null)
            {
                _servicePollTimer.Stop();
                _servicePollTimer.Dispose();
                _servicePollTimer = null;
            }
            if (_notifyIcon != null)
            {
                _notifyIcon.Visible = false;
                _notifyIcon.Dispose();
                _notifyIcon = null;
            }
            if (_trayMenu != null)
            {
                _trayMenu.Dispose();
                _trayMenu = null;
            }
        }

        private void SetStatusLight(Color color)
        {
            if (lblStatusLight != null) lblStatusLight.ForeColor = color;
        }

        private void AppendCertificate(string subject, string md5, string sha256)
        {
            AppendLog("TLS established.");
            AppendLog("Certificate: " + subject);
            AppendLog("MD5       : " + md5);
            AppendLog("SHA-256   : " + sha256);
        }

        private static string EmptyAsNone(string value)
        {
            return string.IsNullOrEmpty(value) ? "<none>" : value;
        }

        private static string JoinValues(System.Collections.Generic.IList<string> values)
        {
            if (values == null || values.Count == 0)
                return "<none>";
            return string.Join(", ", new System.Collections.Generic.List<string>(values).ToArray());
        }

        private static string YesNo(bool value)
        {
            return value ? "YES" : "NO";
        }

        private static string FormatMiB(long bytes)
        {
            if (bytes <= 0) return "0.00 MiB";
            return (bytes / 1048576.0).ToString("0.00") + " MiB";
        }

        private void AppendInnerExceptions(Exception exception)
        {
            Exception current = exception == null ? null : exception.InnerException;
            int depth = 1;
            while (current != null && depth <= 5)
            {
                AppendLog("TLS inner #" + depth + ": " + current.GetType().Name + ": " + current.Message);
                current = current.InnerException;
                depth++;
            }
        }

        private void AppendLog(string text)
        {
            txtLog.AppendText(text + Environment.NewLine);
        }
    }
}
