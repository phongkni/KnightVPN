using System;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using System.Threading;

namespace KnightVPN.Protocol
{
    public sealed class WindowsCommandResult
    {
        public int ExitCode { get; set; }
        public string StandardOutput { get; set; }
        public string StandardError { get; set; }
    }

    /// <summary>
    /// Phase-7-only Windows network configuration. It assigns only the Kerio
    /// VPN address/mask to the temporary Wintun adapter, with no default
    /// gateway and no DNS changes. Wintun adapter removal removes the connected
    /// route again at the end of the test.
    /// </summary>
    public static class WindowsTunnelConfigurator
    {
        public static bool IsAdministrator()
        {
            WindowsIdentity identity = WindowsIdentity.GetCurrent();
            if (identity == null)
                return false;
            WindowsPrincipal principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }

        public static WindowsCommandResult ConfigureIpv4(string adapterName, string address, string mask)
        {
            if (string.IsNullOrWhiteSpace(adapterName))
                throw new ArgumentException("Adapter name is required.", "adapterName");

            // The adapter can take a short moment to become visible to netsh.
            WindowsCommandResult last = null;
            for (int attempt = 1; attempt <= 8; attempt++)
            {
                last = RunNetsh(string.Format(
                    "interface ipv4 set address name=\"{0}\" source=static address={1} mask={2} gateway=none store=active",
                    EscapeNetshName(adapterName), address, mask));
                if (last.ExitCode == 0)
                    break;
                Thread.Sleep(400);
            }

            if (last == null || last.ExitCode != 0)
                return last;

            // Conservative MTU for the first live forwarding test. This is an
            // active-only setting and disappears with the temporary adapter.
            WindowsCommandResult mtu = RunNetsh(string.Format(
                "interface ipv4 set subinterface \"{0}\" mtu=1400 store=active",
                EscapeNetshName(adapterName)));
            if (mtu.ExitCode != 0)
            {
                if (!string.IsNullOrWhiteSpace(mtu.StandardError))
                    last.StandardError = Append(last.StandardError, "MTU warning: " + mtu.StandardError.Trim());
                if (!string.IsNullOrWhiteSpace(mtu.StandardOutput))
                    last.StandardError = Append(last.StandardError, "MTU warning: " + mtu.StandardOutput.Trim());
            }

            return last;
        }

        /// <summary>
        /// netsh can return before the IPv4 address is fully visible through
        /// IP Helper. Wait until Windows reports the address on the Wintun
        /// interface before generating the first Ping packet.
        /// </summary>
        public static bool WaitForIpv4Ready(
            string adapterName,
            string expectedAddress,
            int timeoutMilliseconds,
            out int interfaceIndex,
            out string operationalStatus)
        {
            interfaceIndex = 0;
            operationalStatus = string.Empty;
            if (timeoutMilliseconds < 500)
                timeoutMilliseconds = 500;

            IPAddress expected;
            if (!IPAddress.TryParse(expectedAddress, out expected) || expected.AddressFamily != AddressFamily.InterNetwork)
                throw new ArgumentException("Invalid expected IPv4 address: " + expectedAddress + ".", "expectedAddress");

            Stopwatch wait = Stopwatch.StartNew();
            while (wait.ElapsedMilliseconds < timeoutMilliseconds)
            {
                NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
                for (int i = 0; i < interfaces.Length; i++)
                {
                    NetworkInterface networkInterface = interfaces[i];
                    if (!string.Equals(networkInterface.Name, adapterName, StringComparison.OrdinalIgnoreCase))
                        continue;

                    operationalStatus = networkInterface.OperationalStatus.ToString();
                    try
                    {
                        IPInterfaceProperties properties = networkInterface.GetIPProperties();
                        IPv4InterfaceProperties ipv4 = properties.GetIPv4Properties();
                        if (ipv4 != null)
                            interfaceIndex = ipv4.Index;

                        foreach (UnicastIPAddressInformation unicast in properties.UnicastAddresses)
                        {
                            if (unicast.Address.AddressFamily == AddressFamily.InterNetwork && unicast.Address.Equals(expected))
                            {
                                // Give the route table a small extra settling window.
                                Thread.Sleep(500);
                                return true;
                            }
                        }
                    }
                    catch (NetworkInformationException)
                    {
                        // The interface may still be initializing. Retry.
                    }
                }

                Thread.Sleep(250);
            }

            return false;
        }

        private static WindowsCommandResult RunNetsh(string arguments)
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = "netsh.exe";
            psi.Arguments = arguments;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;

            using (Process process = Process.Start(psi))
            {
                string stdout = process.StandardOutput.ReadToEnd();
                string stderr = process.StandardError.ReadToEnd();
                process.WaitForExit();
                return new WindowsCommandResult
                {
                    ExitCode = process.ExitCode,
                    StandardOutput = stdout == null ? string.Empty : stdout.Trim(),
                    StandardError = stderr == null ? string.Empty : stderr.Trim()
                };
            }
        }

        private static string EscapeNetshName(string value)
        {
            return value.Replace("\"", string.Empty);
        }

        private static string Append(string current, string extra)
        {
            if (string.IsNullOrEmpty(current))
                return extra;
            if (string.IsNullOrEmpty(extra))
                return current;
            return current + Environment.NewLine + extra;
        }
    }
}
