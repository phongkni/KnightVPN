using System;
using System.Windows.Forms;

namespace KnightVPN.Client
{
    internal partial class SettingsForm : Form
    {
        private readonly string _uiPreference;

        public string PreferredLanguage { get; private set; }
        public bool EnableBalloonMessages { get; private set; }
        public bool StartWithWindows { get; private set; }
        public bool StartMinimized { get; private set; }

        public SettingsForm(
            string currentUiPreference,
            string preferredLanguage,
            bool enableBalloonMessages,
            bool startWithWindows,
            bool startMinimized)
        {
            _uiPreference = UiLanguage.Normalize(currentUiPreference);
            PreferredLanguage = UiLanguage.Normalize(preferredLanguage);
            EnableBalloonMessages = enableBalloonMessages;
            StartWithWindows = startWithWindows;
            StartMinimized = startMinimized;

            InitializeComponent();
            try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            ApplyLanguage();
            PopulateLanguageCombo();
            chkEnableBalloon.Checked = enableBalloonMessages;
            chkStartWithWindows.Checked = startWithWindows;
            chkStartMinimized.Checked = startMinimized;
            UpdateStartupControls();
        }

        private void ApplyLanguage()
        {
            Text = UiLanguage.Text(_uiPreference, "SettingsTitle");
            lblPreferredLanguage.Text = UiLanguage.Text(_uiPreference, "PreferredLanguage");
            chkEnableBalloon.Text = UiLanguage.Text(_uiPreference, "EnableBalloon");
            chkStartWithWindows.Text = UiLanguage.Text(_uiPreference, "StartWithWindows");
            chkStartMinimized.Text = UiLanguage.Text(_uiPreference, "StartMinimized");
            btnOk.Text = UiLanguage.Text(_uiPreference, "Ok");
            btnCancel.Text = UiLanguage.Text(_uiPreference, "Cancel");
        }

        private void PopulateLanguageCombo()
        {
            cboLanguage.Items.Clear();
            cboLanguage.Items.Add(new LanguageItem(UiLanguage.Automatic, UiLanguage.DisplayName(_uiPreference, UiLanguage.Automatic)));
            cboLanguage.Items.Add(new LanguageItem(UiLanguage.English, UiLanguage.DisplayName(_uiPreference, UiLanguage.English)));
            cboLanguage.Items.Add(new LanguageItem(UiLanguage.Vietnamese, UiLanguage.DisplayName(_uiPreference, UiLanguage.Vietnamese)));

            for (int i = 0; i < cboLanguage.Items.Count; i++)
            {
                LanguageItem item = cboLanguage.Items[i] as LanguageItem;
                if (item != null && string.Equals(item.Value, PreferredLanguage, StringComparison.OrdinalIgnoreCase))
                {
                    cboLanguage.SelectedIndex = i;
                    break;
                }
            }
            if (cboLanguage.SelectedIndex < 0) cboLanguage.SelectedIndex = 0;
        }

        private void btnOk_Click(object sender, EventArgs e)
        {
            LanguageItem item = cboLanguage.SelectedItem as LanguageItem;
            PreferredLanguage = item == null ? UiLanguage.Automatic : UiLanguage.Normalize(item.Value);
            EnableBalloonMessages = chkEnableBalloon.Checked;
            StartWithWindows = chkStartWithWindows.Checked;
            StartMinimized = chkStartWithWindows.Checked && chkStartMinimized.Checked;
            DialogResult = DialogResult.OK;
            Close();
        }

        private void chkStartWithWindows_CheckedChanged(object sender, EventArgs e)
        {
            UpdateStartupControls();
        }

        private void UpdateStartupControls()
        {
            chkStartMinimized.Enabled = chkStartWithWindows.Checked;
            if (!chkStartWithWindows.Checked)
                chkStartMinimized.Checked = false;
        }

        private sealed class LanguageItem
        {
            public string Value { get; private set; }
            private readonly string _displayName;

            public LanguageItem(string value, string displayName)
            {
                Value = value;
                _displayName = displayName;
            }

            public override string ToString()
            {
                return _displayName;
            }
        }
    }
}
