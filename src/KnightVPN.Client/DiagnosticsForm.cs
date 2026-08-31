using System;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace KnightVPN.Client
{
    internal sealed class DiagnosticsForm : Form
    {
        private readonly Func<string> _logProvider;
        private readonly string _uiLanguage;
        private readonly TextBox _text;
        private readonly Button _refresh;
        private readonly Button _copy;
        private readonly Button _save;
        private readonly Button _close;

        public DiagnosticsForm(string uiLanguage, Func<string> logProvider)
        {
            try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            _uiLanguage = UiLanguage.Normalize(uiLanguage);
            _logProvider = logProvider;

            Text = UiLanguage.Text(_uiLanguage, "DiagnosticsTitle");
            Font = new System.Drawing.Font("Segoe UI", 9F);
            StartPosition = FormStartPosition.CenterParent;
            MinimumSize = new System.Drawing.Size(700, 460);
            ClientSize = new System.Drawing.Size(820, 560);

            _text = new TextBox();
            _text.Dock = DockStyle.Fill;
            _text.Multiline = true;
            _text.ReadOnly = true;
            _text.WordWrap = false;
            _text.ScrollBars = ScrollBars.Both;
            _text.Font = new System.Drawing.Font("Consolas", 9F);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.Dock = DockStyle.Bottom;
            buttons.Height = 48;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Padding = new Padding(8, 9, 8, 7);

            _close = MakeButton(UiLanguage.Text(_uiLanguage, "Close"));
            _close.Click += delegate { Close(); };
            _save = MakeButton(UiLanguage.Text(_uiLanguage, "SaveLog"));
            _save.Click += Save_Click;
            _copy = MakeButton(UiLanguage.Text(_uiLanguage, "CopyLog"));
            _copy.Click += delegate { RefreshLog(); if (_text.TextLength > 0) Clipboard.SetText(_text.Text); };
            _refresh = MakeButton(UiLanguage.Text(_uiLanguage, "Refresh"));
            _refresh.Click += delegate { RefreshLog(); };

            buttons.Controls.Add(_close);
            buttons.Controls.Add(_save);
            buttons.Controls.Add(_copy);
            buttons.Controls.Add(_refresh);

            Controls.Add(_text);
            Controls.Add(buttons);
            RefreshLog();
        }

        private static Button MakeButton(string text)
        {
            Button button = new Button();
            button.Size = new System.Drawing.Size(96, 28);
            button.Text = text;
            button.UseVisualStyleBackColor = true;
            return button;
        }

        private void RefreshLog()
        {
            try { _text.Text = _logProvider == null ? string.Empty : (_logProvider() ?? string.Empty); }
            catch { _text.Text = string.Empty; }
            _text.SelectionStart = _text.TextLength;
            _text.ScrollToCaret();
        }

        private void Save_Click(object sender, EventArgs e)
        {
            RefreshLog();
            using (SaveFileDialog dialog = new SaveFileDialog())
            {
                dialog.Filter = "Text files (*.txt)|*.txt|All files (*.*)|*.*";
                dialog.FileName = "KnightVPN-Diagnostics-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".txt";
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                File.WriteAllText(dialog.FileName, _text.Text ?? string.Empty, new UTF8Encoding(false));
            }
        }
    }
}
