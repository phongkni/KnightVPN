using System;
using System.Security.Authentication;
using KnightVPN.Protocol;

namespace KnightVPN.Probe
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            if (args.Length == 0 || HasArgument(args, "--help") || HasArgument(args, "-h"))
            {
                Usage();
                return 0;
            }

            string host = args[0];
            int port = 4090;
            string fingerprint = null;
            bool acceptAnyCertificate = false;
            int timeoutMs = 15000;

            for (int i = 1; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Equals(arg, "--port", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    if (!int.TryParse(args[++i], out port) || port < 1 || port > 65535)
                    {
                        Console.Error.WriteLine("Invalid port.");
                        return 2;
                    }
                }
                else if (string.Equals(arg, "--fingerprint", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    fingerprint = args[++i];
                }
                else if (string.Equals(arg, "--accept-any-cert", StringComparison.OrdinalIgnoreCase))
                {
                    acceptAnyCertificate = true;
                }
                else if (string.Equals(arg, "--timeout", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    int seconds;
                    if (!int.TryParse(args[++i], out seconds) || seconds < 1 || seconds > 120)
                    {
                        Console.Error.WriteLine("Invalid timeout. Use 1..120 seconds.");
                        return 2;
                    }
                    timeoutMs = seconds * 1000;
                }
                else
                {
                    Console.Error.WriteLine("Unknown argument: " + arg);
                    Usage();
                    return 2;
                }
            }

            try
            {
                Console.WriteLine("KnightVPN 4090 Probe - Phase 0 / VS2019 / .NET Framework 4.7.2");
                Console.WriteLine();
                Console.WriteLine("[1/4] TCP/TLS connect {0}:{1} ...", host, port);

                KerioProbeResult result = KerioProbe.Run(
                    host,
                    port,
                    fingerprint,
                    acceptAnyCertificate,
                    timeoutMs);

                Console.WriteLine("[2/4] TLS established.");
                Console.WriteLine("      Subject : {0}", result.CertificateSubject);
                Console.WriteLine("      MD5     : {0}", result.CertificateMd5);
                Console.WriteLine("      SHA-256 : {0}", result.CertificateSha256);
                Console.WriteLine("[3/4] TX VERSION v{0}: {1}", KerioProtocol.ClientProtocolVersion, result.TxHex);
                Console.WriteLine("[4/4] RX type=0x{0:X2}, payload={1}", result.RxType, result.RxHex);

                if (!result.IsVersionResponse)
                {
                    Console.Error.WriteLine("Unexpected response. The server did not return the expected VERSION frame.");
                    return 3;
                }

                Console.WriteLine("SUCCESS: Kerio control protocol VERSION negotiation works. Server version = {0}.", result.ServerProtocolVersion.Value);
                return 0;
            }
            catch (AuthenticationException ex)
            {
                Console.Error.WriteLine("TLS/certificate failure: " + ex.Message);
                Console.Error.WriteLine("Use the Kerio certificate fingerprint with --fingerprint.");
                Console.Error.WriteLine("For one-time diagnostics only, use --accept-any-cert to display fingerprints.");
                return 10;
            }
            catch (TimeoutException ex)
            {
                Console.Error.WriteLine("Timeout: " + ex.Message);
                return 11;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Probe failed: {0}: {1}", ex.GetType().Name, ex.Message);
                return 12;
            }
        }

        private static bool HasArgument(string[] args, string value)
        {
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], value, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static void Usage()
        {
            Console.WriteLine("KnightVPN 4090 Probe - Phase 0");
            Console.WriteLine("Visual Studio 2019 + .NET Framework 4.7.2");
            Console.WriteLine();
            Console.WriteLine("Usage:");
            Console.WriteLine("  KnightVPN.Probe.exe <server> [--port 4090] [--fingerprint HEX] [--accept-any-cert] [--timeout 15]");
            Console.WriteLine();
            Console.WriteLine("Examples:");
            Console.WriteLine("  KnightVPN.Probe.exe vpn.example.com --accept-any-cert");
            Console.WriteLine("  KnightVPN.Probe.exe vpn.example.com --fingerprint AA:BB:CC:...");
            Console.WriteLine();
            Console.WriteLine("--accept-any-cert is diagnostic only. Do not use it for production connections.");
        }
    }
}
