using System;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using Microsoft.Win32;

namespace KnightVPN.Client
{
    internal static class WindowsStartupManager
    {
        private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string ValueName = "KnightVPN Client";

        public static string TaskName
        {
            get { return "KnightVPN Client Startup - " + GetCurrentUserSid(); }
        }

        public static bool IsEnabled()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(RunKeyPath, false))
                {
                    object raw = key == null ? null : key.GetValue(ValueName);
                    if (raw != null)
                    {
                        string command = Convert.ToString(raw) ?? string.Empty;
                        string executable = Process.GetCurrentProcess().MainModule.FileName ?? string.Empty;
                        if (executable.Length > 0 && command.IndexOf(executable, StringComparison.OrdinalIgnoreCase) < 0)
                        {
                            bool startMinimized = command.IndexOf("--tray", StringComparison.OrdinalIgnoreCase) >= 0;
                            try { SetEnabled(true, startMinimized); } catch { }
                        }
                        return true;
                    }
                }
            }
            catch { }

            // Phase 14 used an elevated Task Scheduler entry. If it still
            // exists after upgrading from an older source/installer build,
            // migrate it to the normal per-user Run key so Phase 15 no longer
            // elevates the WinForms GUI.
            if (LegacyTaskExists())
            {
                try
                {
                    SetEnabled(true, true);
                    DeleteLegacyTaskBestEffort();
                    return true;
                }
                catch
                {
                    return true;
                }
            }
            return false;
        }

        public static void SetEnabled(bool enabled)
        {
            SetEnabled(enabled, true);
        }

        public static void SetEnabled(bool enabled, bool startMinimized)
        {
            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(RunKeyPath, true))
            {
                if (key == null)
                    throw new InvalidOperationException("Windows per-user startup registry key could not be opened.");

                if (!enabled)
                {
                    key.DeleteValue(ValueName, false);
                    DeleteLegacyTaskBestEffort();
                    return;
                }

                string executable = Process.GetCurrentProcess().MainModule.FileName;
                if (string.IsNullOrWhiteSpace(executable) || !File.Exists(executable))
                    throw new InvalidOperationException("KnightVPN executable path could not be determined.");

                string command = Quote(executable) + (startMinimized ? " --tray" : string.Empty) + " --autostart";
                key.SetValue(ValueName, command, RegistryValueKind.String);
            }
            DeleteLegacyTaskBestEffort();
        }

        private static bool LegacyTaskExists()
        {
            try
            {
                ProcessResult result = RunSchtasks("/Query /TN " + Quote(TaskName));
                return result.ExitCode == 0;
            }
            catch { return false; }
        }

        private static void DeleteLegacyTaskBestEffort()
        {
            try { RunSchtasks("/Delete /F /TN " + Quote(TaskName)); } catch { }
        }

        private static ProcessResult RunSchtasks(string arguments)
        {
            ProcessStartInfo info = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "schtasks.exe"),
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (Process process = Process.Start(info))
            {
                if (process == null) return new ProcessResult(-1);
                if (!process.WaitForExit(5000))
                {
                    try { process.Kill(); } catch { }
                    return new ProcessResult(-1);
                }
                return new ProcessResult(process.ExitCode);
            }
        }

        private static string GetCurrentUserSid()
        {
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                    if (identity != null && identity.User != null) return identity.User.Value;
            }
            catch { }
            return "CurrentUser";
        }

        private static string Quote(string value)
        {
            return "\"" + (value ?? string.Empty).Replace("\"", "\\\"") + "\"";
        }

        private sealed class ProcessResult
        {
            public ProcessResult(int exitCode) { ExitCode = exitCode; }
            public int ExitCode { get; private set; }
        }
    }
}
