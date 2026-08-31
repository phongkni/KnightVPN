using System;
using System.Collections.Generic;

namespace KnightVPN.Client
{
    internal sealed class KnightVpnServerTarget
    {
        public KnightVpnServerTarget(string host, string fingerprint, int index)
        {
            Host = host ?? string.Empty;
            Fingerprint = fingerprint ?? string.Empty;
            Index = index;
        }

        public string Host { get; private set; }
        public string Fingerprint { get; private set; }
        public int Index { get; private set; }
    }

    internal static class KnightVpnServerList
    {
        public static bool TryBuild(
            string serverText,
            string fingerprintText,
            bool requireFingerprint,
            out List<KnightVpnServerTarget> targets,
            out string error)
        {
            targets = new List<KnightVpnServerTarget>();
            error = null;

            List<string> hosts = SplitServers(serverText);
            if (hosts.Count == 0)
            {
                error = "Please enter at least one Kerio VPN server.";
                return false;
            }

            for (int i = 0; i < hosts.Count; i++)
            {
                string host = hosts[i];
                if (!IsReasonableHost(host))
                {
                    error = "Invalid Kerio VPN server entry: '" + host + "'. Enter host names or IP addresses separated by ';'.";
                    return false;
                }
            }

            List<string> fingerprints;
            if (!TryMapFingerprints(fingerprintText, hosts.Count, out fingerprints, out error))
                return false;

            for (int i = 0; i < hosts.Count; i++)
            {
                string fingerprint = fingerprints[i];
                if (requireFingerprint && string.IsNullOrWhiteSpace(fingerprint))
                {
                    error = hosts.Count == 1
                        ? "A certificate fingerprint is required before credentials can be sent."
                        : "A certificate fingerprint is required for every failover server. Use one shared fingerprint, or enter fingerprints separated by ';' in the same order as the Server list.";
                    return false;
                }
                targets.Add(new KnightVpnServerTarget(hosts[i], fingerprint, i));
            }

            return true;
        }

        public static string NormalizeServerText(IEnumerable<KnightVpnServerTarget> targets)
        {
            List<string> hosts = new List<string>();
            if (targets != null)
            {
                foreach (KnightVpnServerTarget target in targets)
                {
                    if (target != null && !string.IsNullOrWhiteSpace(target.Host))
                        hosts.Add(target.Host.Trim());
                }
            }
            return string.Join(";", hosts.ToArray());
        }

        public static string BuildDiscoveredFingerprintText(IList<string> fingerprints)
        {
            if (fingerprints == null || fingerprints.Count == 0)
                return string.Empty;

            bool allSame = true;
            string first = (fingerprints[0] ?? string.Empty).Trim();
            for (int i = 1; i < fingerprints.Count; i++)
            {
                if (!string.Equals(first, (fingerprints[i] ?? string.Empty).Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    allSame = false;
                    break;
                }
            }
            if (allSame)
                return first;

            string[] values = new string[fingerprints.Count];
            for (int i = 0; i < fingerprints.Count; i++)
                values[i] = (fingerprints[i] ?? string.Empty).Trim();
            return string.Join(";", values);
        }

        private static List<string> SplitServers(string value)
        {
            List<string> result = new List<string>();
            string[] parts = (value ?? string.Empty).Split(new[] { ';' }, StringSplitOptions.None);
            for (int i = 0; i < parts.Length; i++)
            {
                string item = (parts[i] ?? string.Empty).Trim();
                if (item.Length == 0)
                    continue;
                result.Add(item);
            }
            return result;
        }

        private static bool TryMapFingerprints(
            string fingerprintText,
            int serverCount,
            out List<string> fingerprints,
            out string error)
        {
            fingerprints = new List<string>();
            error = null;
            string raw = (fingerprintText ?? string.Empty).Trim();

            if (raw.IndexOf(';') < 0)
            {
                for (int i = 0; i < serverCount; i++)
                    fingerprints.Add(raw);
                return true;
            }

            string[] pieces = raw.Split(new[] { ';' }, StringSplitOptions.None);
            int effectiveLength = pieces.Length;
            while (effectiveLength > 0 && string.IsNullOrWhiteSpace(pieces[effectiveLength - 1]))
                effectiveLength--;

            if (effectiveLength == 1)
            {
                string shared = (pieces[0] ?? string.Empty).Trim();
                for (int i = 0; i < serverCount; i++)
                    fingerprints.Add(shared);
                return true;
            }

            if (effectiveLength != serverCount)
            {
                error = "The fingerprint list must contain either one shared fingerprint or exactly one fingerprint per Server entry. Separate fingerprints with ';' in matching order.";
                return false;
            }

            for (int i = 0; i < serverCount; i++)
                fingerprints.Add((pieces[i] ?? string.Empty).Trim());
            return true;
        }

        private static bool IsReasonableHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                return false;
            if (host.IndexOf("//", StringComparison.Ordinal) >= 0)
                return false;
            if (host.IndexOf('/') >= 0 || host.IndexOf('\\') >= 0)
                return false;
            for (int i = 0; i < host.Length; i++)
            {
                if (char.IsWhiteSpace(host[i]))
                    return false;
            }
            return true;
        }
    }
}
