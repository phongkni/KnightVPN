using System;
using System.Drawing;
using System.Windows.Forms;

namespace KnightVPN.Client
{
    /// <summary>
    /// Reliable Kerio-style notification popup. Windows 10/11 may suppress the
    /// legacy NotifyIcon.ShowBalloonTip API for unpackaged/elevated desktop
    /// applications, so KnightVPN renders its own small no-activation popup
    /// beside the notification area when balloon messages are enabled.
    /// </summary>
    internal sealed class BalloonNotificationForm : Form
    {
        private const int WsExToolWindow = 0x00000080;
        private const int WsExNoActivate = 0x08000000;
        private static BalloonNotificationForm _current;
        private readonly Timer _timer;

        private BalloonNotificationForm(Icon appIcon, string title, string message, ToolTipIcon kind)
        {
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            ShowInTaskbar = false;
            TopMost = true;
            MaximizeBox = false;
            MinimizeBox = false;
            ControlBox = false;
            Size = new Size(360, 112);
            BackColor = Color.White;
            Font = SystemFonts.MessageBoxFont;
            Text = title ?? "KnightVPN";

            if (appIcon != null)
            {
                try { Icon = (Icon)appIcon.Clone(); } catch { }
            }

            PictureBox picture = new PictureBox();
            picture.Location = new Point(14, 18);
            picture.Size = new Size(32, 32);
            picture.SizeMode = PictureBoxSizeMode.StretchImage;
            Icon displayIcon = appIcon;
            if (kind == ToolTipIcon.Warning) displayIcon = SystemIcons.Warning;
            else if (kind == ToolTipIcon.Error) displayIcon = SystemIcons.Error;
            else if (kind == ToolTipIcon.Info && displayIcon == null) displayIcon = SystemIcons.Information;
            if (displayIcon != null)
            {
                try { picture.Image = displayIcon.ToBitmap(); } catch { }
            }

            Label titleLabel = new Label();
            titleLabel.AutoEllipsis = true;
            titleLabel.Font = new Font(Font, FontStyle.Bold);
            titleLabel.Location = new Point(58, 14);
            titleLabel.Size = new Size(272, 22);
            titleLabel.Text = string.IsNullOrWhiteSpace(title) ? "KnightVPN" : title;

            Label messageLabel = new Label();
            messageLabel.AutoEllipsis = true;
            messageLabel.Location = new Point(58, 39);
            messageLabel.Size = new Size(282, 50);
            messageLabel.Text = message ?? string.Empty;

            Label closeLabel = new Label();
            closeLabel.AutoSize = false;
            closeLabel.TextAlign = ContentAlignment.MiddleCenter;
            closeLabel.Font = new Font(Font.FontFamily, 11f, FontStyle.Bold);
            closeLabel.Text = "×";
            closeLabel.Cursor = Cursors.Hand;
            closeLabel.Location = new Point(331, 4);
            closeLabel.Size = new Size(22, 22);
            closeLabel.Click += delegate { Close(); };

            Controls.Add(picture);
            Controls.Add(titleLabel);
            Controls.Add(messageLabel);
            Controls.Add(closeLabel);

            _timer = new Timer();
            _timer.Interval = 4200;
            _timer.Tick += delegate
            {
                _timer.Stop();
                Close();
            };

            Shown += delegate
            {
                Screen screen = Screen.FromPoint(Cursor.Position);
                Rectangle area = screen.WorkingArea;
                Location = new Point(area.Right - Width - 12, area.Bottom - Height - 12);
                _timer.Start();
            };
            Paint += delegate(object sender, PaintEventArgs e)
            {
                using (Pen pen = new Pen(Color.FromArgb(170, 170, 170)))
                    e.Graphics.DrawRectangle(pen, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
            };
            FormClosed += delegate
            {
                _timer.Stop();
                _timer.Dispose();
                if (ReferenceEquals(_current, this)) _current = null;
            };
        }

        protected override bool ShowWithoutActivation
        {
            get { return true; }
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= WsExToolWindow | WsExNoActivate;
                return cp;
            }
        }

        public static void ShowPopup(Icon appIcon, string title, string message, ToolTipIcon kind)
        {
            if (_current != null && !_current.IsDisposed)
            {
                try { _current.Close(); } catch { }
            }
            _current = new BalloonNotificationForm(appIcon, title, message, kind);
            _current.Show();
        }
    }
}
