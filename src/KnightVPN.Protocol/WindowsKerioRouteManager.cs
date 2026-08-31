using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace KnightVPN.Protocol
{
    public sealed class KerioAppliedRoute
    {
        public string Network { get; set; }
        public string Mask { get; set; }
        public int PrefixLength { get; set; }
        public bool Applied { get; set; }
        public bool Skipped { get; set; }
        public string Reason { get; set; }
        public int ExitCode { get; set; }

        public string Prefix
        {
            get { return Network + "/" + PrefixLength; }
        }
    }

    /// <summary>
    /// Applies only explicit non-default Kerio ROUTES to the temporary Wintun
    /// interface. Routes are store=active and are also explicitly removed
    /// before adapter disposal. The routed tunnel deliberately ignores 0.0.0.0/0, IPv6,
    /// multicast/link-local/loopback ranges, and any route containing the
    /// Kerio public server endpoint so the control channel cannot route into
    /// its own tunnel.
    /// </summary>
    public static class WindowsKerioRouteManager
    {
        public static List<KerioAppliedRoute> Apply(
            string adapterName,
            int interfaceIndex,
            KerioRoutes routes,
            string assignedVpnIp,
            string assignedSubnetMask,
            string kerioServerIpv4)
        {
            List<KerioAppliedRoute> results = new List<KerioAppliedRoute>();
            if (routes == null || !routes.IsValid || routes.Entries == null)
                return results;

            for (int i = 0; i < routes.Entries.Count; i++)
            {
                KerioRouteEntry entry = routes.Entries[i];
                KerioAppliedRoute item = Validate(entry, assignedVpnIp, assignedSubnetMask, kerioServerIpv4);
                results.Add(item);
                if (item.Skipped)
                    continue;

                WindowsCommandResult command = RunNetsh(string.Format(
                    "interface ipv4 add route prefix={0}/{1} interface=\"{2}\" nexthop=0.0.0.0 metric=5 store=active",
                    item.Network,
                    item.PrefixLength,
                    EscapeNetshName(adapterName)));
                item.ExitCode = command.ExitCode;
                if (command.ExitCode == 0)
                {
                    item.Applied = true;
                    item.Reason = "Applied to Wintun interface index " + interfaceIndex + ".";
                }
                else
                {
                    item.Reason = FirstNonEmpty(command.StandardError, command.StandardOutput, "netsh failed with exit code " + command.ExitCode + ".");
                }
            }

            return results;
        }

        public static void Remove(string adapterName, IList<KerioAppliedRoute> routes)
        {
            if (routes == null)
                return;

            for (int i = 0; i < routes.Count; i++)
            {
                KerioAppliedRoute route = routes[i];
                if (route == null || !route.Applied)
                    continue;

                try
                {
                    RunNetsh(string.Format(
                        "interface ipv4 delete route prefix={0}/{1} interface=\"{2}\" store=active",
                        route.Network,
                        route.PrefixLength,
                        EscapeNetshName(adapterName)));
                }
                catch
                {
                    // Adapter deletion will also remove active interface routes.
                }
            }
        }

        public static bool ContainsDestination(IList<KerioAppliedRoute> routes, string destination)
        {
            if (routes == null || string.IsNullOrWhiteSpace(destination))
                return false;

            IPAddress address;
            if (!IPAddress.TryParse(destination, out address) || address.AddressFamily != AddressFamily.InterNetwork)
                return false;

            uint value = ToUInt32(address);
            for (int i = 0; i < routes.Count; i++)
            {
                KerioAppliedRoute route = routes[i];
                if (route == null || !route.Applied)
                    continue;

                IPAddress networkAddress;
                IPAddress maskAddress;
                if (!IPAddress.TryParse(route.Network, out networkAddress) ||
                    !IPAddress.TryParse(route.Mask, out maskAddress))
                    continue;

                uint mask = ToUInt32(maskAddress);
                if ((value & mask) == (ToUInt32(networkAddress) & mask))
                    return true;
            }

            return false;
        }

        private static KerioAppliedRoute Validate(
            KerioRouteEntry entry,
            string assignedVpnIp,
            string assignedSubnetMask,
            string kerioServerIpv4)
        {
            KerioAppliedRoute result = new KerioAppliedRoute();
            if (entry == null)
            {
                result.Skipped = true;
                result.Reason = "Empty ROUTES entry.";
                return result;
            }

            result.Network = entry.Network;
            result.Mask = entry.Mask;

            IPAddress network;
            IPAddress mask;
            if (!IPAddress.TryParse(entry.Network, out network) || network.AddressFamily != AddressFamily.InterNetwork ||
                !IPAddress.TryParse(entry.Mask, out mask) || mask.AddressFamily != AddressFamily.InterNetwork)
            {
                result.Skipped = true;
                result.Reason = "Invalid IPv4 network/mask.";
                return result;
            }

            int prefix;
            if (!TryMaskToPrefix(mask, out prefix))
            {
                result.Skipped = true;
                result.Reason = "Non-contiguous IPv4 mask.";
                return result;
            }
            result.PrefixLength = prefix;

            uint maskValue = ToUInt32(mask);
            uint normalized = ToUInt32(network) & maskValue;
            result.Network = FromUInt32(normalized).ToString();

            if (prefix == 0)
            {
                result.Skipped = true;
                result.Reason = "Default route is deliberately not applied in this phase.";
                return result;
            }

            byte first = FromUInt32(normalized).GetAddressBytes()[0];
            byte second = FromUInt32(normalized).GetAddressBytes()[1];
            if (first == 0 || first == 127 || first >= 224 || (first == 169 && second == 254))
            {
                result.Skipped = true;
                result.Reason = "Reserved, loopback, multicast, or link-local route is not applied.";
                return result;
            }

            IPAddress assigned;
            IPAddress assignedMask;
            if (IPAddress.TryParse(assignedVpnIp, out assigned) && IPAddress.TryParse(assignedSubnetMask, out assignedMask))
            {
                uint aMask = ToUInt32(assignedMask);
                uint aNetwork = ToUInt32(assigned) & aMask;
                if (aNetwork == normalized && aMask == maskValue)
                {
                    result.Skipped = true;
                    result.Reason = "Assigned VPN subnet is already on-link.";
                    return result;
                }
            }

            IPAddress server;
            if (IPAddress.TryParse(kerioServerIpv4, out server) && server.AddressFamily == AddressFamily.InterNetwork)
            {
                if ((ToUInt32(server) & maskValue) == normalized)
                {
                    result.Skipped = true;
                    result.Reason = "Route contains the Kerio public server endpoint; skipped to avoid tunnel recursion.";
                    return result;
                }
            }

            if (ConflictsWithExistingConnectedSubnet(result.Network, result.Mask, adapterNameToIgnore: "KnightVPN"))
            {
                result.Skipped = true;
                result.Reason = "Route overlaps an existing connected Windows subnet; skipped in this phase.";
                return result;
            }

            return result;
        }

        private static bool ConflictsWithExistingConnectedSubnet(string network, string mask, string adapterNameToIgnore)
        {
            IPAddress routeNetwork;
            IPAddress routeMask;
            if (!IPAddress.TryParse(network, out routeNetwork) || !IPAddress.TryParse(mask, out routeMask))
                return false;

            uint targetNetwork = ToUInt32(routeNetwork);
            uint targetMask = ToUInt32(routeMask);

            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            for (int i = 0; i < interfaces.Length; i++)
            {
                NetworkInterface ni = interfaces[i];
                if (string.Equals(ni.Name, adapterNameToIgnore, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (ni.OperationalStatus != OperationalStatus.Up)
                    continue;

                try
                {
                    foreach (UnicastIPAddressInformation unicast in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (unicast.Address.AddressFamily != AddressFamily.InterNetwork || unicast.IPv4Mask == null)
                            continue;

                        uint localMask = ToUInt32(unicast.IPv4Mask);
                        uint localNetwork = ToUInt32(unicast.Address) & localMask;
                        uint commonMask = targetMask & localMask;
                        if ((targetNetwork & commonMask) == (localNetwork & commonMask))
                            return true;
                    }
                }
                catch (NetworkInformationException) { }
            }

            return false;
        }

        private static bool TryMaskToPrefix(IPAddress mask, out int prefix)
        {
            prefix = 0;
            byte[] bytes = mask.GetAddressBytes();
            bool zeroSeen = false;
            for (int i = 0; i < bytes.Length; i++)
            {
                for (int bit = 7; bit >= 0; bit--)
                {
                    bool one = (bytes[i] & (1 << bit)) != 0;
                    if (one)
                    {
                        if (zeroSeen) return false;
                        prefix++;
                    }
                    else
                    {
                        zeroSeen = true;
                    }
                }
            }
            return true;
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
            return (value ?? string.Empty).Replace("\"", string.Empty);
        }

        private static string FirstNonEmpty(string a, string b, string c)
        {
            if (!string.IsNullOrWhiteSpace(a)) return a.Trim();
            if (!string.IsNullOrWhiteSpace(b)) return b.Trim();
            return c;
        }
    }
}
