using System;
using System.Reflection;
using System.Windows.Forms;
using KnightVPN.Protocol;

namespace KnightVPN.Client
{
    internal sealed class AboutForm : Form
    {
        public AboutForm(string uiLanguage)
        {
            try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            Text = UiLanguage.Text(uiLanguage, "AboutTitle");
            Font = new System.Drawing.Font("Segoe UI", 9F);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new System.Drawing.Size(480, 292);

            Label title = new Label();
            title.AutoSize = true;
            title.Font = new System.Drawing.Font("Segoe UI", 16F, System.Drawing.FontStyle.Bold);
            title.Location = new System.Drawing.Point(20, 18);
            title.Text = "KnightVPN Client";

            Label subtitle = new Label();
            subtitle.AutoSize = true;
            subtitle.Location = new System.Drawing.Point(22, 55);
            subtitle.Text = UiLanguage.Text(uiLanguage, "AboutSubtitle");

            TextBox info = new TextBox();
            info.Location = new System.Drawing.Point(23, 86);
            info.Size = new System.Drawing.Size(434, 145);
            info.Multiline = true;
            info.ReadOnly = true;
            info.BorderStyle = BorderStyle.FixedSingle;
            info.ScrollBars = ScrollBars.Vertical;
            info.Text = BuildInfoText(uiLanguage);

            Button ok = new Button();
            ok.Location = new System.Drawing.Point(365, 247);
            ok.Size = new System.Drawing.Size(92, 29);
            ok.Text = UiLanguage.Text(uiLanguage, "Ok");
            ok.DialogResult = DialogResult.OK;

            Controls.Add(title);
            Controls.Add(subtitle);
            Controls.Add(info);
            Controls.Add(ok);
            AcceptButton = ok;
            CancelButton = ok;
        }

        private static string BuildInfoText(string uiLanguage)
        {
            Version version = Assembly.GetExecutingAssembly().GetName().Version;
            uint wintunVersion = WintunAdapter.GetRunningDriverVersionSafe();
            string wintun = wintunVersion == 0 ? UiLanguage.Text(uiLanguage, "NotLoaded") : "0x" + wintunVersion.ToString("X8");

            string serviceState = KnightVpnServiceManager.IsInstalled()
                ? (KnightVpnServiceManager.IsRunning() ? "Installed / Running" : "Installed / Stopped")
                : "Not installed";

            return
                UiLanguage.Text(uiLanguage, "Version") + ": " + (version == null ? "<unknown>" : version.ToString()) + Environment.NewLine +
                UiLanguage.Text(uiLanguage, "Architecture") + ": " + WindowsArchitectureInfo.GetDescription() + Environment.NewLine +
                ".NET Framework CLR: " + Environment.Version + Environment.NewLine +
                "KnightVPN Service: " + serviceState + Environment.NewLine +
                "GUI privilege: asInvoker (no Administrator requirement)" + Environment.NewLine +
                "Wintun driver: " + wintun + Environment.NewLine +
                UiLanguage.Text(uiLanguage, "ProfilesFile") + ": " + KnightVpnProfileStore.CatalogPath + Environment.NewLine +
                Environment.NewLine +
                "Kerio :4090 protocol core: Phase 15 Windows Service production baseline";
        }
    }
}
