namespace KnightVPN.Client
{
    partial class SettingsForm
    {
        private System.ComponentModel.IContainer components = null;
        private System.Windows.Forms.Label lblPreferredLanguage;
        private System.Windows.Forms.ComboBox cboLanguage;
        private System.Windows.Forms.CheckBox chkEnableBalloon;
        private System.Windows.Forms.CheckBox chkStartWithWindows;
        private System.Windows.Forms.CheckBox chkStartMinimized;
        private System.Windows.Forms.Button btnOk;
        private System.Windows.Forms.Button btnCancel;
        private System.Windows.Forms.Panel pnlBottom;

        protected override void Dispose(bool disposing)
        {
            if (disposing && (components != null)) components.Dispose();
            base.Dispose(disposing);
        }

        private void InitializeComponent()
        {
            this.lblPreferredLanguage = new System.Windows.Forms.Label();
            this.cboLanguage = new System.Windows.Forms.ComboBox();
            this.chkEnableBalloon = new System.Windows.Forms.CheckBox();
            this.chkStartWithWindows = new System.Windows.Forms.CheckBox();
            this.chkStartMinimized = new System.Windows.Forms.CheckBox();
            this.btnOk = new System.Windows.Forms.Button();
            this.btnCancel = new System.Windows.Forms.Button();
            this.pnlBottom = new System.Windows.Forms.Panel();
            this.pnlBottom.SuspendLayout();
            this.SuspendLayout();
            // lblPreferredLanguage
            this.lblPreferredLanguage.AutoSize = true;
            this.lblPreferredLanguage.Location = new System.Drawing.Point(10, 22);
            this.lblPreferredLanguage.Name = "lblPreferredLanguage";
            this.lblPreferredLanguage.Size = new System.Drawing.Size(113, 15);
            this.lblPreferredLanguage.TabIndex = 0;
            this.lblPreferredLanguage.Text = "Preferred Language:";
            // cboLanguage
            this.cboLanguage.DropDownStyle = System.Windows.Forms.ComboBoxStyle.DropDownList;
            this.cboLanguage.FormattingEnabled = true;
            this.cboLanguage.Location = new System.Drawing.Point(132, 18);
            this.cboLanguage.Name = "cboLanguage";
            this.cboLanguage.Size = new System.Drawing.Size(164, 23);
            this.cboLanguage.TabIndex = 1;
            // chkEnableBalloon
            this.chkEnableBalloon.AutoSize = true;
            this.chkEnableBalloon.Location = new System.Drawing.Point(12, 57);
            this.chkEnableBalloon.Name = "chkEnableBalloon";
            this.chkEnableBalloon.Size = new System.Drawing.Size(159, 19);
            this.chkEnableBalloon.TabIndex = 2;
            this.chkEnableBalloon.Text = "Enable balloon messages";
            this.chkEnableBalloon.UseVisualStyleBackColor = true;
            // chkStartWithWindows
            this.chkStartWithWindows.AutoSize = true;
            this.chkStartWithWindows.Location = new System.Drawing.Point(12, 87);
            this.chkStartWithWindows.Name = "chkStartWithWindows";
            this.chkStartWithWindows.Size = new System.Drawing.Size(156, 19);
            this.chkStartWithWindows.TabIndex = 3;
            this.chkStartWithWindows.Text = "Start KnightVPN with Windows";
            this.chkStartWithWindows.UseVisualStyleBackColor = true;
            this.chkStartWithWindows.CheckedChanged += new System.EventHandler(this.chkStartWithWindows_CheckedChanged);
            // chkStartMinimized
            this.chkStartMinimized.AutoSize = true;
            this.chkStartMinimized.Location = new System.Drawing.Point(31, 117);
            this.chkStartMinimized.Name = "chkStartMinimized";
            this.chkStartMinimized.Size = new System.Drawing.Size(167, 19);
            this.chkStartMinimized.TabIndex = 4;
            this.chkStartMinimized.Text = "Start minimized to system tray";
            this.chkStartMinimized.UseVisualStyleBackColor = true;
            // pnlBottom
            this.pnlBottom.BackColor = System.Drawing.SystemColors.Control;
            this.pnlBottom.BorderStyle = System.Windows.Forms.BorderStyle.FixedSingle;
            this.pnlBottom.Controls.Add(this.btnOk);
            this.pnlBottom.Controls.Add(this.btnCancel);
            this.pnlBottom.Dock = System.Windows.Forms.DockStyle.Bottom;
            this.pnlBottom.Location = new System.Drawing.Point(0, 153);
            this.pnlBottom.Name = "pnlBottom";
            this.pnlBottom.Size = new System.Drawing.Size(390, 56);
            this.pnlBottom.TabIndex = 5;
            // btnOk
            this.btnOk.Location = new System.Drawing.Point(183, 14);
            this.btnOk.Name = "btnOk";
            this.btnOk.Size = new System.Drawing.Size(91, 28);
            this.btnOk.TabIndex = 0;
            this.btnOk.Text = "OK";
            this.btnOk.UseVisualStyleBackColor = true;
            this.btnOk.Click += new System.EventHandler(this.btnOk_Click);
            // btnCancel
            this.btnCancel.DialogResult = System.Windows.Forms.DialogResult.Cancel;
            this.btnCancel.Location = new System.Drawing.Point(285, 14);
            this.btnCancel.Name = "btnCancel";
            this.btnCancel.Size = new System.Drawing.Size(91, 28);
            this.btnCancel.TabIndex = 1;
            this.btnCancel.Text = "Cancel";
            this.btnCancel.UseVisualStyleBackColor = true;
            // SettingsForm
            this.AcceptButton = this.btnOk;
            this.AutoScaleDimensions = new System.Drawing.SizeF(7F, 15F);
            this.AutoScaleMode = System.Windows.Forms.AutoScaleMode.Font;
            this.CancelButton = this.btnCancel;
            this.ClientSize = new System.Drawing.Size(390, 209);
            this.Controls.Add(this.pnlBottom);
            this.Controls.Add(this.chkStartMinimized);
            this.Controls.Add(this.chkStartWithWindows);
            this.Controls.Add(this.chkEnableBalloon);
            this.Controls.Add(this.cboLanguage);
            this.Controls.Add(this.lblPreferredLanguage);
            this.Font = new System.Drawing.Font("Segoe UI", 9F);
            this.FormBorderStyle = System.Windows.Forms.FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Name = "SettingsForm";
            this.ShowIcon = true;
            this.ShowInTaskbar = false;
            this.StartPosition = System.Windows.Forms.FormStartPosition.CenterParent;
            this.Text = "KnightVPN Client Settings";
            this.pnlBottom.ResumeLayout(false);
            this.ResumeLayout(false);
            this.PerformLayout();
        }
    }
}
