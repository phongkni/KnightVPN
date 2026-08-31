using System.ServiceProcess;

namespace KnightVPN.Service
{
    internal sealed class KnightVpnWindowsService : ServiceBase
    {
        private KnightVpnServiceHost _host;
        private KnightVpnServicePipeServer _pipe;

        public KnightVpnWindowsService()
        {
            ServiceName = KnightVPN.Protocol.KnightVpnServiceProtocol.ServiceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = true;
        }

        protected override void OnStart(string[] args)
        {
            _host = new KnightVpnServiceHost();
            _pipe = new KnightVpnServicePipeServer(_host);
            _pipe.Start();
        }

        protected override void OnStop()
        {
            StopCore();
        }

        protected override void OnShutdown()
        {
            StopCore();
            base.OnShutdown();
        }

        private void StopCore()
        {
            KnightVpnServiceHost host = _host;
            KnightVpnServicePipeServer pipe = _pipe;
            _host = null;
            _pipe = null;

            if (host != null)
            {
                host.StopSystem();
                host.WaitForStop(15000);
            }
            if (pipe != null)
                pipe.Stop();
        }
    }
}
