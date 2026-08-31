namespace KnightVPN.Client
{
    partial class MainForm
    {
        private System.ComponentModel.IContainer components = null;
        private System.Windows.Forms.Label lblTitle;
        private System.Windows.Forms.Label lblStatus;
        private System.Windows.Forms.Label lblStats;
        private System.Windows.Forms.Label lblServer;
        private System.Windows.Forms.TextBox txtServer;
        private System.Windows.Forms.Label lblPort;
        private System.Windows.Forms.TextBox txtPort;
        private System.Windows.Forms.Label lblUsername;
        private System.Windows.Forms.TextBox txtUsername;
        private System.Windows.Forms.Label lblPassword;
        private System.Windows.Forms.TextBox txtPassword;
        private System.Windows.Forms.Label lblFingerprint;
        private System.Windows.Forms.TextBox txtFingerprint;
        private System.Windows.Forms.Label lblProbeTarget;
        private System.Windows.Forms.TextBox txtProbeTarget;
        private System.Windows.Forms.Label lblDnsTestName;
        private System.Windows.Forms.TextBox txtDnsTestName;
        private System.Windows.Forms.CheckBox chkSavePassword;
        private System.Windows.Forms.CheckBox chkPersistentConnection;
        private System.Windows.Forms.CheckBox chkAutoReconnect;
        private System.Windows.Forms.CheckBox chkAutomaticRekey;
        private System.Windows.Forms.CheckBox chkAcceptAnyCert;
        private System.Windows.Forms.Button btnProbe;
        private System.Windows.Forms.Button btnConnect;
        private System.Windows.Forms.Button btnDisconnect;
        private System.Windows.Forms.Button btnSettings;
        private System.Windows.Forms.Button btnCopyLog;
        private System.Windows.Forms.TextBox txtLog;
        private System.Windows.Forms.Label lblNote;
        private System.Windows.Forms.Label lblStatusLight;
        private System.Windows.Forms.Label lblConnection;
        private System.Windows.Forms.ComboBox cboConnection;
        private System.Windows.Forms.Button btnNewConnection;
        private System.Windows.Forms.Button btnRenameConnection;
        private System.Windows.Forms.Button btnDeleteConnection;
        private System.Windows.Forms.Button btnDiagnostics;
        private System.Windows.Forms.Button btnAbout;

        protected override void Dispose(bool disposing)
        {
            if (disposing && (components != null)) components.Dispose();
            base.Dispose(disposing);
        }

        private void InitializeComponent()
        {
            this.lblTitle = new System.Windows.Forms.Label();
            this.lblStatus = new System.Windows.Forms.Label();
            this.lblStats = new System.Windows.Forms.Label();
            this.lblServer = new System.Windows.Forms.Label();
            this.txtServer = new System.Windows.Forms.TextBox();
            this.lblPort = new System.Windows.Forms.Label();
            this.txtPort = new System.Windows.Forms.TextBox();
            this.lblUsername = new System.Windows.Forms.Label();
            this.txtUsername = new System.Windows.Forms.TextBox();
            this.lblPassword = new System.Windows.Forms.Label();
            this.txtPassword = new System.Windows.Forms.TextBox();
            this.lblFingerprint = new System.Windows.Forms.Label();
            this.txtFingerprint = new System.Windows.Forms.TextBox();
            this.lblProbeTarget = new System.Windows.Forms.Label();
            this.txtProbeTarget = new System.Windows.Forms.TextBox();
            this.lblDnsTestName = new System.Windows.Forms.Label();
            this.txtDnsTestName = new System.Windows.Forms.TextBox();
            this.chkSavePassword = new System.Windows.Forms.CheckBox();
            this.chkPersistentConnection = new System.Windows.Forms.CheckBox();
            this.chkAutoReconnect = new System.Windows.Forms.CheckBox();
            this.chkAutomaticRekey = new System.Windows.Forms.CheckBox();
            this.chkAcceptAnyCert = new System.Windows.Forms.CheckBox();
            this.btnProbe = new System.Windows.Forms.Button();
            this.btnConnect = new System.Windows.Forms.Button();
            this.btnDisconnect = new System.Windows.Forms.Button();
            this.btnSettings = new System.Windows.Forms.Button();
            this.lblNote = new System.Windows.Forms.Label();
            this.txtLog = new System.Windows.Forms.TextBox();
            this.btnCopyLog = new System.Windows.Forms.Button();
            this.lblStatusLight = new System.Windows.Forms.Label();
            this.lblConnection = new System.Windows.Forms.Label();
            this.cboConnection = new System.Windows.Forms.ComboBox();
            this.btnNewConnection = new System.Windows.Forms.Button();
            this.btnRenameConnection = new System.Windows.Forms.Button();
            this.btnDeleteConnection = new System.Windows.Forms.Button();
            this.btnDiagnostics = new System.Windows.Forms.Button();
            this.btnAbout = new System.Windows.Forms.Button();
            this.SuspendLayout();
            // lblTitle
            this.lblTitle.AutoSize = true;
            this.lblTitle.Font = new System.Drawing.Font("Segoe UI", 13.5F, System.Drawing.FontStyle.Bold);
            this.lblTitle.Location = new System.Drawing.Point(19, 16);
            this.lblTitle.Name = "lblTitle";
            this.lblTitle.Size = new System.Drawing.Size(167, 25);
            this.lblTitle.TabIndex = 0;
            this.lblTitle.Text = "KnightVPN Client";
            // lblStatusLight
            this.lblStatusLight.AutoSize = true;
            this.lblStatusLight.Font = new System.Drawing.Font("Segoe UI", 11F, System.Drawing.FontStyle.Bold);
            this.lblStatusLight.ForeColor = System.Drawing.Color.Gray;
            this.lblStatusLight.Location = new System.Drawing.Point(20, 47);
            this.lblStatusLight.Name = "lblStatusLight";
            this.lblStatusLight.Size = new System.Drawing.Size(18, 20);
            this.lblStatusLight.TabIndex = 1;
            this.lblStatusLight.Text = "●";
            // lblStatus
            this.lblStatus.AutoSize = true;
            this.lblStatus.Location = new System.Drawing.Point(43, 50);
            this.lblStatus.Name = "lblStatus";
            this.lblStatus.Size = new System.Drawing.Size(41, 15);
            this.lblStatus.TabIndex = 2;
            this.lblStatus.Text = "Ready";
            // lblStats
            this.lblStats.AutoSize = true;
            this.lblStats.Location = new System.Drawing.Point(21, 73);
            this.lblStats.Name = "lblStats";
            this.lblStats.Size = new System.Drawing.Size(79, 15);
            this.lblStats.TabIndex = 3;
            this.lblStats.Text = "Disconnected";
            // lblConnection
            this.lblConnection.AutoSize = true;
            this.lblConnection.Location = new System.Drawing.Point(21, 108);
            this.lblConnection.Name = "lblConnection";
            this.lblConnection.Size = new System.Drawing.Size(70, 15);
            this.lblConnection.TabIndex = 40;
            this.lblConnection.Text = "Connection:";
            // cboConnection
            this.cboConnection.DropDownStyle = System.Windows.Forms.ComboBoxStyle.DropDownList;
            this.cboConnection.FormattingEnabled = true;
            this.cboConnection.Location = new System.Drawing.Point(110, 104);
            this.cboConnection.Name = "cboConnection";
            this.cboConnection.Size = new System.Drawing.Size(255, 23);
            this.cboConnection.TabIndex = 41;
            this.cboConnection.SelectedIndexChanged += new System.EventHandler(this.cboConnection_SelectedIndexChanged);
            // btnNewConnection
            this.btnNewConnection.Location = new System.Drawing.Point(373, 102);
            this.btnNewConnection.Name = "btnNewConnection";
            this.btnNewConnection.Size = new System.Drawing.Size(68, 27);
            this.btnNewConnection.TabIndex = 42;
            this.btnNewConnection.Text = "New...";
            this.btnNewConnection.UseVisualStyleBackColor = true;
            this.btnNewConnection.Click += new System.EventHandler(this.btnNewConnection_Click);
            // btnRenameConnection
            this.btnRenameConnection.Location = new System.Drawing.Point(447, 102);
            this.btnRenameConnection.Name = "btnRenameConnection";
            this.btnRenameConnection.Size = new System.Drawing.Size(70, 27);
            this.btnRenameConnection.TabIndex = 43;
            this.btnRenameConnection.Text = "Rename...";
            this.btnRenameConnection.UseVisualStyleBackColor = true;
            this.btnRenameConnection.Click += new System.EventHandler(this.btnRenameConnection_Click);
            // btnDeleteConnection
            this.btnDeleteConnection.Location = new System.Drawing.Point(523, 102);
            this.btnDeleteConnection.Name = "btnDeleteConnection";
            this.btnDeleteConnection.Size = new System.Drawing.Size(64, 27);
            this.btnDeleteConnection.TabIndex = 44;
            this.btnDeleteConnection.Text = "Delete";
            this.btnDeleteConnection.UseVisualStyleBackColor = true;
            this.btnDeleteConnection.Click += new System.EventHandler(this.btnDeleteConnection_Click);
            // lblServer
            this.lblServer.AutoSize = true;
            this.lblServer.Location = new System.Drawing.Point(21, 144);
            this.lblServer.Name = "lblServer";
            this.lblServer.Size = new System.Drawing.Size(42, 15);
            this.lblServer.TabIndex = 4;
            this.lblServer.Text = "Server:";
            // txtServer
            this.txtServer.Location = new System.Drawing.Point(110, 140);
            this.txtServer.Name = "txtServer";
            this.txtServer.Size = new System.Drawing.Size(341, 23);
            this.txtServer.TabIndex = 5;
            // lblPort
            this.lblPort.AutoSize = true;
            this.lblPort.Location = new System.Drawing.Point(467, 144);
            this.lblPort.Name = "lblPort";
            this.lblPort.Size = new System.Drawing.Size(32, 15);
            this.lblPort.TabIndex = 6;
            this.lblPort.Text = "Port:";
            // txtPort
            this.txtPort.Location = new System.Drawing.Point(505, 140);
            this.txtPort.Name = "txtPort";
            this.txtPort.Size = new System.Drawing.Size(82, 23);
            this.txtPort.TabIndex = 7;
            // lblUsername
            this.lblUsername.AutoSize = true;
            this.lblUsername.Location = new System.Drawing.Point(21, 177);
            this.lblUsername.Name = "lblUsername";
            this.lblUsername.Size = new System.Drawing.Size(63, 15);
            this.lblUsername.TabIndex = 8;
            this.lblUsername.Text = "Username:";
            // txtUsername
            this.txtUsername.Location = new System.Drawing.Point(110, 173);
            this.txtUsername.Name = "txtUsername";
            this.txtUsername.Size = new System.Drawing.Size(175, 23);
            this.txtUsername.TabIndex = 9;
            // lblPassword
            this.lblPassword.AutoSize = true;
            this.lblPassword.Location = new System.Drawing.Point(300, 177);
            this.lblPassword.Name = "lblPassword";
            this.lblPassword.Size = new System.Drawing.Size(60, 15);
            this.lblPassword.TabIndex = 10;
            this.lblPassword.Text = "Password:";
            // txtPassword
            this.txtPassword.Location = new System.Drawing.Point(366, 173);
            this.txtPassword.Name = "txtPassword";
            this.txtPassword.Size = new System.Drawing.Size(221, 23);
            this.txtPassword.TabIndex = 11;
            this.txtPassword.UseSystemPasswordChar = true;
            // lblFingerprint
            this.lblFingerprint.AutoSize = true;
            this.lblFingerprint.Location = new System.Drawing.Point(21, 210);
            this.lblFingerprint.Name = "lblFingerprint";
            this.lblFingerprint.Size = new System.Drawing.Size(70, 15);
            this.lblFingerprint.TabIndex = 12;
            this.lblFingerprint.Text = "Fingerprint:";
            // txtFingerprint
            this.txtFingerprint.Location = new System.Drawing.Point(110, 206);
            this.txtFingerprint.Name = "txtFingerprint";
            this.txtFingerprint.Size = new System.Drawing.Size(477, 23);
            this.txtFingerprint.TabIndex = 13;
            // lblProbeTarget
            this.lblProbeTarget.AutoSize = true;
            this.lblProbeTarget.Location = new System.Drawing.Point(21, 243);
            this.lblProbeTarget.Name = "lblProbeTarget";
            this.lblProbeTarget.Size = new System.Drawing.Size(79, 15);
            this.lblProbeTarget.TabIndex = 14;
            this.lblProbeTarget.Text = "Health target:";
            // txtProbeTarget
            this.txtProbeTarget.Location = new System.Drawing.Point(110, 239);
            this.txtProbeTarget.Name = "txtProbeTarget";
            this.txtProbeTarget.Size = new System.Drawing.Size(175, 23);
            this.txtProbeTarget.TabIndex = 15;
            // lblDnsTestName
            this.lblDnsTestName.AutoSize = true;
            this.lblDnsTestName.Location = new System.Drawing.Point(300, 243);
            this.lblDnsTestName.Name = "lblDnsTestName";
            this.lblDnsTestName.Size = new System.Drawing.Size(88, 15);
            this.lblDnsTestName.TabIndex = 16;
            this.lblDnsTestName.Text = "DNS test name:";
            // txtDnsTestName
            this.txtDnsTestName.Location = new System.Drawing.Point(394, 239);
            this.txtDnsTestName.Name = "txtDnsTestName";
            this.txtDnsTestName.Size = new System.Drawing.Size(193, 23);
            this.txtDnsTestName.TabIndex = 17;
            // chkSavePassword
            this.chkSavePassword.AutoSize = true;
            this.chkSavePassword.Location = new System.Drawing.Point(24, 276);
            this.chkSavePassword.Name = "chkSavePassword";
            this.chkSavePassword.Size = new System.Drawing.Size(103, 19);
            this.chkSavePassword.TabIndex = 18;
            this.chkSavePassword.Text = "Save password";
            this.chkSavePassword.UseVisualStyleBackColor = true;
            // chkPersistentConnection
            this.chkPersistentConnection.AutoSize = true;
            this.chkPersistentConnection.Location = new System.Drawing.Point(165, 276);
            this.chkPersistentConnection.Name = "chkPersistentConnection";
            this.chkPersistentConnection.Size = new System.Drawing.Size(136, 19);
            this.chkPersistentConnection.TabIndex = 19;
            this.chkPersistentConnection.Text = "Persistent connection";
            this.chkPersistentConnection.UseVisualStyleBackColor = true;
            // btnSettings
            this.btnSettings.Location = new System.Drawing.Point(449, 270);
            this.btnSettings.Name = "btnSettings";
            this.btnSettings.Size = new System.Drawing.Size(138, 29);
            this.btnSettings.TabIndex = 20;
            this.btnSettings.Text = "Settings...";
            this.btnSettings.UseVisualStyleBackColor = true;
            this.btnSettings.Click += new System.EventHandler(this.btnSettings_Click);
            // chkAutoReconnect
            this.chkAutoReconnect.AutoSize = true;
            this.chkAutoReconnect.Checked = true;
            this.chkAutoReconnect.CheckState = System.Windows.Forms.CheckState.Checked;
            this.chkAutoReconnect.Location = new System.Drawing.Point(24, 305);
            this.chkAutoReconnect.Name = "chkAutoReconnect";
            this.chkAutoReconnect.Size = new System.Drawing.Size(110, 19);
            this.chkAutoReconnect.TabIndex = 21;
            this.chkAutoReconnect.Text = "Auto reconnect";
            this.chkAutoReconnect.UseVisualStyleBackColor = true;
            // chkAutomaticRekey
            this.chkAutomaticRekey.AutoSize = true;
            this.chkAutomaticRekey.Checked = true;
            this.chkAutomaticRekey.CheckState = System.Windows.Forms.CheckState.Checked;
            this.chkAutomaticRekey.Location = new System.Drawing.Point(165, 305);
            this.chkAutomaticRekey.Name = "chkAutomaticRekey";
            this.chkAutomaticRekey.Size = new System.Drawing.Size(184, 19);
            this.chkAutomaticRekey.TabIndex = 22;
            this.chkAutomaticRekey.Text = "Automatic Kerio re-key (32 MiB)";
            this.chkAutomaticRekey.UseVisualStyleBackColor = true;
            // chkAcceptAnyCert
            this.chkAcceptAnyCert.AutoSize = true;
            this.chkAcceptAnyCert.Checked = true;
            this.chkAcceptAnyCert.CheckState = System.Windows.Forms.CheckState.Checked;
            this.chkAcceptAnyCert.Location = new System.Drawing.Point(24, 333);
            this.chkAcceptAnyCert.Name = "chkAcceptAnyCert";
            this.chkAcceptAnyCert.Size = new System.Drawing.Size(246, 19);
            this.chkAcceptAnyCert.TabIndex = 23;
            this.chkAcceptAnyCert.Text = "Allow untrusted certificate for PROBE only";
            this.chkAcceptAnyCert.UseVisualStyleBackColor = true;
            // btnProbe
            this.btnProbe.Location = new System.Drawing.Point(24, 365);
            this.btnProbe.Name = "btnProbe";
            this.btnProbe.Size = new System.Drawing.Size(142, 30);
            this.btnProbe.TabIndex = 24;
            this.btnProbe.Text = "Probe TLS / VERSION";
            this.btnProbe.UseVisualStyleBackColor = true;
            this.btnProbe.Click += new System.EventHandler(this.btnProbe_Click);
            // btnConnect
            this.btnConnect.Location = new System.Drawing.Point(298, 365);
            this.btnConnect.Name = "btnConnect";
            this.btnConnect.Size = new System.Drawing.Size(138, 30);
            this.btnConnect.TabIndex = 25;
            this.btnConnect.Text = "Connect";
            this.btnConnect.UseVisualStyleBackColor = true;
            this.btnConnect.Click += new System.EventHandler(this.btnConnect_Click);
            // btnDisconnect
            this.btnDisconnect.Location = new System.Drawing.Point(449, 365);
            this.btnDisconnect.Name = "btnDisconnect";
            this.btnDisconnect.Size = new System.Drawing.Size(138, 30);
            this.btnDisconnect.TabIndex = 26;
            this.btnDisconnect.Text = "Disconnect";
            this.btnDisconnect.UseVisualStyleBackColor = true;
            this.btnDisconnect.Click += new System.EventHandler(this.btnDisconnect_Click);
            // lblNote
            this.lblNote.AutoSize = true;
            this.lblNote.Location = new System.Drawing.Point(21, 409);
            this.lblNote.Name = "lblNote";
            this.lblNote.Size = new System.Drawing.Size(560, 15);
            this.lblNote.TabIndex = 27;
            this.lblNote.Text = "Phase 15; Windows Service VPN engine; Close minimizes to tray; ';' enables server failover.";
            // txtLog
            this.txtLog.Font = new System.Drawing.Font("Consolas", 9F);
            this.txtLog.Location = new System.Drawing.Point(24, 436);
            this.txtLog.Multiline = true;
            this.txtLog.Name = "txtLog";
            this.txtLog.ReadOnly = true;
            this.txtLog.ScrollBars = System.Windows.Forms.ScrollBars.Both;
            this.txtLog.Size = new System.Drawing.Size(563, 255);
            this.txtLog.TabIndex = 28;
            this.txtLog.WordWrap = false;
            // btnCopyLog
            this.btnCopyLog.Location = new System.Drawing.Point(497, 700);
            this.btnCopyLog.Name = "btnCopyLog";
            this.btnCopyLog.Size = new System.Drawing.Size(90, 28);
            this.btnCopyLog.TabIndex = 29;
            this.btnCopyLog.Text = "Copy log";
            this.btnCopyLog.UseVisualStyleBackColor = true;
            this.btnCopyLog.Click += new System.EventHandler(this.btnCopyLog_Click);
            // btnDiagnostics
            this.btnDiagnostics.Location = new System.Drawing.Point(285, 700);
            this.btnDiagnostics.Name = "btnDiagnostics";
            this.btnDiagnostics.Size = new System.Drawing.Size(96, 28);
            this.btnDiagnostics.TabIndex = 45;
            this.btnDiagnostics.Text = "Diagnostics...";
            this.btnDiagnostics.UseVisualStyleBackColor = true;
            this.btnDiagnostics.Click += new System.EventHandler(this.btnDiagnostics_Click);
            // btnAbout
            this.btnAbout.Location = new System.Drawing.Point(389, 700);
            this.btnAbout.Name = "btnAbout";
            this.btnAbout.Size = new System.Drawing.Size(96, 28);
            this.btnAbout.TabIndex = 46;
            this.btnAbout.Text = "About...";
            this.btnAbout.UseVisualStyleBackColor = true;
            this.btnAbout.Click += new System.EventHandler(this.btnAbout_Click);
            // MainForm
            this.AutoScaleDimensions = new System.Drawing.SizeF(7F, 15F);
            this.AutoScaleMode = System.Windows.Forms.AutoScaleMode.Font;
            this.ClientSize = new System.Drawing.Size(612, 742);
            this.Controls.Add(this.lblStatusLight);
            this.Controls.Add(this.btnAbout);
            this.Controls.Add(this.btnDiagnostics);
            this.Controls.Add(this.btnDeleteConnection);
            this.Controls.Add(this.btnRenameConnection);
            this.Controls.Add(this.btnNewConnection);
            this.Controls.Add(this.cboConnection);
            this.Controls.Add(this.lblConnection);
            this.Controls.Add(this.btnSettings);
            this.Controls.Add(this.chkPersistentConnection);
            this.Controls.Add(this.btnCopyLog);
            this.Controls.Add(this.txtLog);
            this.Controls.Add(this.lblNote);
            this.Controls.Add(this.btnDisconnect);
            this.Controls.Add(this.btnConnect);
            this.Controls.Add(this.btnProbe);
            this.Controls.Add(this.chkAcceptAnyCert);
            this.Controls.Add(this.chkAutomaticRekey);
            this.Controls.Add(this.chkAutoReconnect);
            this.Controls.Add(this.chkSavePassword);
            this.Controls.Add(this.txtDnsTestName);
            this.Controls.Add(this.lblDnsTestName);
            this.Controls.Add(this.txtProbeTarget);
            this.Controls.Add(this.lblProbeTarget);
            this.Controls.Add(this.txtFingerprint);
            this.Controls.Add(this.lblFingerprint);
            this.Controls.Add(this.txtPassword);
            this.Controls.Add(this.lblPassword);
            this.Controls.Add(this.txtUsername);
            this.Controls.Add(this.lblUsername);
            this.Controls.Add(this.txtPort);
            this.Controls.Add(this.lblPort);
            this.Controls.Add(this.txtServer);
            this.Controls.Add(this.lblServer);
            this.Controls.Add(this.lblStats);
            this.Controls.Add(this.lblStatus);
            this.Controls.Add(this.lblTitle);
            this.Font = new System.Drawing.Font("Segoe UI", 9F);
            this.FormBorderStyle = System.Windows.Forms.FormBorderStyle.FixedSingle;
            this.MaximizeBox = false;
            this.Name = "MainForm";
            this.StartPosition = System.Windows.Forms.FormStartPosition.CenterScreen;
            this.Text = "KnightVPN Client";
            this.ResumeLayout(false);
            this.PerformLayout();
        }
    }
}
