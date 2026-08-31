using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace KnightVPN.Protocol
{
    public sealed class KerioDnsConfigurationResult
    {
        public string RawDns1 { get; set; }
        public string RawDns2 { get; set; }
        public string EffectiveDns1 { get; set; }
        public string EffectiveDns2 { get; set; }
        public string DnsSuffix { get; set; }
        public bool Dns1LoopbackMarkerTranslated { get; set; }
        public bool Dns2LoopbackMarkerTranslated { get; set; }
        public bool DnsServersConfigured { get; set; }
        public bool DnsSuffixConfigured { get; set; }
        public bool InterfaceMetricConfigured { get; set; }
        public int DnsServerExitCode { get; set; }
        public int DnsSuffixExitCode { get; set; }
        public int InterfaceMetricExitCode { get; set; }
        public string Error { get; set; }

        public bool Success
        {
            get
            {
                return DnsServersConfigured &&
                    (string.IsNullOrWhiteSpace(DnsSuffix) || DnsSuffixConfigured);
            }
        }

        public string EffectiveServers
        {
            get
            {
                if (string.IsNullOrWhiteSpace(EffectiveDns1))
                    return string.IsNullOrWhiteSpace(EffectiveDns2) ? string.Empty : EffectiveDns2;
                if (string.IsNullOrWhiteSpace(EffectiveDns2))
                    return EffectiveDns1;
                return EffectiveDns1 + ", " + EffectiveDns2;
            }
        }
    }

    /// <summary>
    /// Configures DNS only on the temporary KnightVPN Wintun interface.
    /// Kerio 9.6.1 Linux client analysis shows a special server-side marker:
    /// when R_IPCONFIG returns DNS 127.0.0.1, the official client substitutes
    /// the first host of the assigned VPN subnet (network + 1). For the live
    /// test network 172.27.232.36/24 this becomes 172.27.232.1.
    ///
    /// The adapter is temporary, so DNS settings disappear with adapter
    /// removal. No global DNS search list and no NRPT policy are changed in
    /// Phase 10.
    /// </summary>
    public static class WindowsKerioDnsManager
    {
        private const string KerioLoopbackDnsMarker = "127.0.0.1";

        public static KerioDnsConfigurationResult Configure(
            string adapterName,
            int interfaceIndex,
            string rawDns1,
            string rawDns2,
            string dnsSuffix,
            string assignedVpnIp,
            string assignedSubnetMask)
        {
            if (string.IsNullOrWhiteSpace(adapterName))
                throw new ArgumentException("Adapter name is required.", "adapterName");
            if (interfaceIndex <= 0)
                throw new ArgumentOutOfRangeException("interfaceIndex");

            KerioDnsConfigurationResult result = new KerioDnsConfigurationResult();
            result.RawDns1 = NormalizeIpv4(rawDns1);
            result.RawDns2 = NormalizeIpv4(rawDns2);
            result.DnsSuffix = NormalizeDnsSuffix(dnsSuffix);

            bool translated1;
            bool translated2;
            result.EffectiveDns1 = ResolveEffectiveDns(
                result.RawDns1,
                assignedVpnIp,
                assignedSubnetMask,
                out translated1);
            result.EffectiveDns2 = ResolveEffectiveDns(
                result.RawDns2,
                assignedVpnIp,
                assignedSubnetMask,
                out translated2);
            result.Dns1LoopbackMarkerTranslated = translated1;
            result.Dns2LoopbackMarkerTranslated = translated2;

            // Prefer the VPN interface for interface-scoped name resolution.
            WindowsCommandResult metric = RunNetsh(string.Format(
                CultureInfo.InvariantCulture,
                "interface ipv4 set interface interface={0} metric=5 store=active",
                interfaceIndex));
            result.InterfaceMetricExitCode = metric.ExitCode;
            result.InterfaceMetricConfigured = metric.ExitCode == 0;

            string primary = FirstNonEmpty(result.EffectiveDns1, result.EffectiveDns2);
            if (string.IsNullOrWhiteSpace(primary))
            {
                result.DnsServerExitCode = -1;
                result.Error = "Kerio R_IPCONFIG did not provide a usable IPv4 DNS server.";
                return result;
            }

            string primaryArguments = string.Format(
                CultureInfo.InvariantCulture,
                "interface ipv4 set dnsservers name=\"{0}\" source=static address={1} register=none validate=no",
                EscapeNetshName(adapterName),
                primary);
            WindowsCommandResult dns = null;
            for (int attempt = 1; attempt <= 4; attempt++)
            {
                dns = RunNetsh(primaryArguments);
                if (dns.ExitCode == 0)
                    break;
                Thread.Sleep(300);
            }
            result.DnsServerExitCode = dns == null ? -1 : dns.ExitCode;
            if (dns == null || dns.ExitCode != 0)
            {
                result.Error = dns == null
                    ? "netsh DNS configuration did not run."
                    : FirstNonEmpty(dns.StandardError, dns.StandardOutput, "netsh DNS configuration failed.");
                return result;
            }

            string secondary = string.Equals(primary, result.EffectiveDns1, StringComparison.OrdinalIgnoreCase)
                ? result.EffectiveDns2
                : result.EffectiveDns1;
            if (!string.IsNullOrWhiteSpace(secondary) &&
                !string.Equals(primary, secondary, StringComparison.OrdinalIgnoreCase))
            {
                WindowsCommandResult secondaryResult = RunNetsh(string.Format(
                    CultureInfo.InvariantCulture,
                    "interface ipv4 add dnsservers name=\"{0}\" address={1} index=2 validate=no",
                    EscapeNetshName(adapterName),
                    secondary));
                if (secondaryResult.ExitCode != 0)
                {
                    result.Error = "Primary DNS was configured, but secondary DNS failed: " +
                        FirstNonEmpty(secondaryResult.StandardError, secondaryResult.StandardOutput,
                            "netsh exit code " + secondaryResult.ExitCode + ".");
                    return result;
                }
            }
            result.DnsServersConfigured = true;

            if (string.IsNullOrWhiteSpace(result.DnsSuffix))
            {
                result.DnsSuffixConfigured = true;
                result.DnsSuffixExitCode = 0;
                return result;
            }

            // Set only the connection-specific suffix. This avoids changing the
            // machine-wide DNS suffix/search list.
            string command = string.Format(
                CultureInfo.InvariantCulture,
                "Set-DnsClient -InterfaceIndex {0} -ConnectionSpecificSuffix '{1}' -RegisterThisConnectionsAddress $false -UseSuffixWhenRegistering $false",
                interfaceIndex,
                EscapePowerShellLiteral(result.DnsSuffix));
            WindowsCommandResult suffix = null;
            for (int attempt = 1; attempt <= 4; attempt++)
            {
                suffix = RunPowerShell(command);
                if (suffix.ExitCode == 0)
                    break;
                Thread.Sleep(350);
            }
            result.DnsSuffixExitCode = suffix == null ? -1 : suffix.ExitCode;
            result.DnsSuffixConfigured = suffix != null && suffix.ExitCode == 0;
            if (!result.DnsSuffixConfigured)
            {
                result.Error = "DNS servers were configured, but the connection-specific DNS suffix failed: " +
                    (suffix == null
                        ? "PowerShell DNS suffix configuration did not run."
                        : FirstNonEmpty(suffix.StandardError, suffix.StandardOutput,
                            "PowerShell exit code " + suffix.ExitCode + "."));
            }

            return result;
        }

        public static void Clear(string adapterName, int interfaceIndex)
        {
            if (string.IsNullOrWhiteSpace(adapterName))
                return;

            try
            {
                RunNetsh(string.Format(
                    CultureInfo.InvariantCulture,
                    "interface ipv4 delete dnsservers name=\"{0}\" address=all validate=no",
                    EscapeNetshName(adapterName)));
            }
            catch { }

            if (interfaceIndex > 0)
            {
                try
                {
                    RunPowerShell(string.Format(
                        CultureInfo.InvariantCulture,
                        "Set-DnsClient -InterfaceIndex {0} -ConnectionSpecificSuffix '' -RegisterThisConnectionsAddress $false -UseSuffixWhenRegistering $false",
                        interfaceIndex));
                }
                catch { }
            }
        }

        public static string ResolveEffectiveDns(
            string rawDns,
            string assignedVpnIp,
            string assignedSubnetMask,
            out bool loopbackMarkerTranslated)
        {
            loopbackMarkerTranslated = false;
            string normalized = NormalizeIpv4(rawDns);
            if (string.IsNullOrWhiteSpace(normalized) || normalized == "0.0.0.0")
                return string.Empty;

            if (!string.Equals(normalized, KerioLoopbackDnsMarker, StringComparison.OrdinalIgnoreCase))
                return normalized;

            IPAddress vpn;
            IPAddress mask;
            if (!IPAddress.TryParse(assignedVpnIp, out vpn) || vpn.AddressFamily != AddressFamily.InterNetwork ||
                !IPAddress.TryParse(assignedSubnetMask, out mask) || mask.AddressFamily != AddressFamily.InterNetwork)
                return string.Empty;

            uint maskValue = ToUInt32(mask);
            uint network = ToUInt32(vpn) & maskValue;
            uint firstHost = network | 1U;
            loopbackMarkerTranslated = true;
            return FromUInt32(firstHost).ToString();
        }

        private static string NormalizeIpv4(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;
            IPAddress address;
            if (!IPAddress.TryParse(value.Trim(), out address) || address.AddressFamily != AddressFamily.InterNetwork)
                return string.Empty;
            return address.ToString();
        }

        private static string NormalizeDnsSuffix(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;

            string suffix = value.Trim().Trim('.');
            if (suffix.Length == 0 || suffix.Length > 253)
                return string.Empty;

            string[] labels = suffix.Split('.');
            for (int i = 0; i < labels.Length; i++)
            {
                string label = labels[i];
                if (label.Length == 0 || label.Length > 63)
                    return string.Empty;
                if (label[0] == '-' || label[label.Length - 1] == '-')
                    return string.Empty;
                for (int c = 0; c < label.Length; c++)
                {
                    char ch = label[c];
                    if (!(char.IsLetterOrDigit(ch) || ch == '-'))
                        return string.Empty;
                }
            }
            return suffix;
        }

        private static WindowsCommandResult RunNetsh(string arguments)
        {
            return RunProcess("netsh.exe", arguments);
        }

        private static WindowsCommandResult RunPowerShell(string command)
        {
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(command));
            return RunProcess(
                "powershell.exe",
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded);
        }

        private static WindowsCommandResult RunProcess(string fileName, string arguments)
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = fileName;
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
            return (value ?? string.Empty).Replace("\"", string.Empty);
        }

        private static string EscapePowerShellLiteral(string value)
        {
            return (value ?? string.Empty).Replace("'", "''");
        }

        private static string FirstNonEmpty(string a, string b)
        {
            if (!string.IsNullOrWhiteSpace(a)) return a;
            return b ?? string.Empty;
        }

        private static string FirstNonEmpty(string a, string b, string c)
        {
            if (!string.IsNullOrWhiteSpace(a)) return a.Trim();
            if (!string.IsNullOrWhiteSpace(b)) return b.Trim();
            return c;
        }

        private static uint ToUInt32(IPAddress address)
        {
            byte[] b = address.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        private static IPAddress FromUInt32(uint value)
        {
            return new IPAddress(new byte[]
            {
                (byte)(value >> 24),
                (byte)(value >> 16),
                (byte)(value >> 8),
                (byte)value
            });
        }
    }
}
