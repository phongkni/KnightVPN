using System;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

namespace KnightVPN.Client
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            if (HasArgument(args, "--remove-startup"))
            {
                try { WindowsStartupManager.SetEnabled(false); } catch { }
                return;
            }

            bool startMinimized = HasArgument(args, "--tray");
            string mutexName = BuildMutexName();

            bool createdNew;
            using (Mutex mutex = new Mutex(true, mutexName, out createdNew))
            {
                if (!createdNew)
                {
                    MessageBox.Show(
                        "KnightVPN Client is already running. Check the notification area (system tray).",
                        "KnightVPN",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                    return;
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new MainForm(startMinimized));
                GC.KeepAlive(mutex);
            }
        }

        private static bool HasArgument(string[] args, string value)
        {
            if (args == null) return false;
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], value, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static string BuildMutexName()
        {
            string sid = "CurrentUser";
            try
            {
                WindowsIdentity identity = WindowsIdentity.GetCurrent();
                if (identity != null && identity.User != null)
                    sid = identity.User.Value;
            }
            catch { }
            return "Local\\KnightVPN.Client." + sid;
        }
    }
}
