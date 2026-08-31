using System;
using System.Windows.Forms;

namespace KnightVPN.Client
{
    internal sealed class ProfileNameForm : Form
    {
        private readonly TextBox _textName;
        private readonly string _uiLanguage;
        private readonly Label _label;
        private readonly Button _ok;
        private readonly Button _cancel;

        public ProfileNameForm(string uiLanguage, string title, string initialValue)
        {
            try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            _uiLanguage = UiLanguage.Normalize(uiLanguage);
            Text = title;
            Font = new System.Drawing.Font("Segoe UI", 9F);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new System.Drawing.Size(360, 128);

            _label = new Label();
            _label.AutoSize = true;
            _label.Location = new System.Drawing.Point(14, 18);
            _label.Text = UiLanguage.Text(uiLanguage, "ConnectionName");

            _textName = new TextBox();
            _textName.Location = new System.Drawing.Point(17, 42);
            _textName.Size = new System.Drawing.Size(326, 23);
            _textName.Text = initialValue ?? string.Empty;

            _ok = new Button();
            _ok.Location = new System.Drawing.Point(170, 84);
            _ok.Size = new System.Drawing.Size(82, 28);
            _ok.Text = UiLanguage.Text(uiLanguage, "Ok");
            _ok.Click += Ok_Click;

            _cancel = new Button();
            _cancel.Location = new System.Drawing.Point(261, 84);
            _cancel.Size = new System.Drawing.Size(82, 28);
            _cancel.Text = UiLanguage.Text(uiLanguage, "Cancel");
            _cancel.DialogResult = DialogResult.Cancel;

            Controls.Add(_label);
            Controls.Add(_textName);
            Controls.Add(_ok);
            Controls.Add(_cancel);
            AcceptButton = _ok;
            CancelButton = _cancel;
        }

        public string ProfileName { get; private set; }

        private void Ok_Click(object sender, EventArgs e)
        {
            string value = (_textName.Text ?? string.Empty).Trim();
            if (value.Length == 0)
            {
                MessageBox.Show(this,
                    UiLanguage.Text(_uiLanguage, "ConnectionNameRequired"),
                    "KnightVPN",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                _textName.Focus();
                return;
            }
            ProfileName = value;
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
