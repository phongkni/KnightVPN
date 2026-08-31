using System;
using System.ServiceProcess;

namespace KnightVPN.Service
{
    internal static class Program
    {
        private static void Main(string[] args)
        {
            if (HasArgument(args, "--console"))
            {
                RunConsole();
                return;
            }

            ServiceBase.Run(new KnightVpnWindowsService());
        }

        private static void RunConsole()
        {
            KnightVpnServiceHost host = new KnightVpnServiceHost();
            KnightVpnServicePipeServer pipe = new KnightVpnServicePipeServer(host);
            pipe.Start();
            Console.WriteLine("KnightVPN Service console mode is running. Press ENTER to stop.");
            Console.ReadLine();
            host.StopSystem();
            host.WaitForStop(15000);
            pipe.Stop();
        }

        private static bool HasArgument(string[] args, string value)
        {
            if (args == null) return false;
            for (int i = 0; i < args.Length; i++)
                if (string.Equals(args[i], value, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
    }
}
