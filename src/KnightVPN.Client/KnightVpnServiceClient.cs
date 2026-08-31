using System;
using System.IO.Pipes;
using System.ServiceProcess;
using KnightVPN.Protocol;

namespace KnightVPN.Client
{
    internal sealed class KnightVpnServiceClient
    {
        public KnightVpnServiceResponse Ping(int timeoutMilliseconds)
        {
            return Send(new KnightVpnServiceRequest { Command = KnightVpnServiceCommand.Ping }, timeoutMilliseconds);
        }

        public KnightVpnServiceResponse Connect(KnightVpnServiceConnectionOptions options, int timeoutMilliseconds)
        {
            return Send(new KnightVpnServiceRequest
            {
                Command = KnightVpnServiceCommand.Connect,
                Connection = options
            }, timeoutMilliseconds);
        }

        public KnightVpnServiceResponse Disconnect(int timeoutMilliseconds)
        {
            return Send(new KnightVpnServiceRequest { Command = KnightVpnServiceCommand.Disconnect }, timeoutMilliseconds);
        }

        public KnightVpnServiceResponse GetStatus(int timeoutMilliseconds)
        {
            return Send(new KnightVpnServiceRequest { Command = KnightVpnServiceCommand.GetStatus }, timeoutMilliseconds);
        }

        public KnightVpnServiceResponse GetLog(int offset, int timeoutMilliseconds)
        {
            return Send(new KnightVpnServiceRequest
            {
                Command = KnightVpnServiceCommand.GetLog,
                LogOffset = offset
            }, timeoutMilliseconds);
        }

        public KnightVpnServiceResponse ClearLog(int timeoutMilliseconds)
        {
            return Send(new KnightVpnServiceRequest { Command = KnightVpnServiceCommand.ClearLog }, timeoutMilliseconds);
        }

        private static KnightVpnServiceResponse Send(KnightVpnServiceRequest request, int timeoutMilliseconds)
        {
            using (NamedPipeClientStream pipe = new NamedPipeClientStream(
                ".",
                KnightVpnServiceProtocol.PipeName,
                PipeDirection.InOut,
                PipeOptions.None))
            {
                pipe.Connect(timeoutMilliseconds <= 0 ? 3000 : timeoutMilliseconds);
                KnightVpnServiceProtocol.WriteRequest(pipe, request);
                return KnightVpnServiceProtocol.ReadResponse(pipe);
            }
        }
    }

    internal static class KnightVpnServiceManager
    {
        public static bool IsInstalled()
        {
            try
            {
                using (ServiceController controller = new ServiceController(KnightVpnServiceProtocol.ServiceName))
                {
                    ServiceControllerStatus status = controller.Status;
                    return status == ServiceControllerStatus.Running ||
                           status == ServiceControllerStatus.Stopped ||
                           status == ServiceControllerStatus.StartPending ||
                           status == ServiceControllerStatus.StopPending ||
                           status == ServiceControllerStatus.Paused ||
                           status == ServiceControllerStatus.PausePending ||
                           status == ServiceControllerStatus.ContinuePending;
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool IsRunning()
        {
            try
            {
                using (ServiceController controller = new ServiceController(KnightVpnServiceProtocol.ServiceName))
                    return controller.Status == ServiceControllerStatus.Running;
            }
            catch
            {
                return false;
            }
        }

        public static bool TryStart(int timeoutMilliseconds, out string error)
        {
            error = string.Empty;
            try
            {
                using (ServiceController controller = new ServiceController(KnightVpnServiceProtocol.ServiceName))
                {
                    controller.Refresh();
                    int waitMs = timeoutMilliseconds <= 0 ? 10000 : timeoutMilliseconds;
                    if (controller.Status == ServiceControllerStatus.Running)
                        return true;
                    if (controller.Status == ServiceControllerStatus.StopPending)
                    {
                        controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromMilliseconds(waitMs));
                        controller.Refresh();
                    }
                    if (controller.Status == ServiceControllerStatus.Paused)
                        controller.Continue();
                    else if (controller.Status == ServiceControllerStatus.Stopped)
                        controller.Start();
                    controller.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(waitMs));
                    controller.Refresh();
                    return controller.Status == ServiceControllerStatus.Running;
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }
    }
}
