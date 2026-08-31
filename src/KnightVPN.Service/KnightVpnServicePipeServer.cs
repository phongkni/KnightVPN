using System;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using KnightVPN.Protocol;

namespace KnightVPN.Service
{
    internal sealed class KnightVpnServicePipeServer
    {
        private readonly KnightVpnServiceHost _host;
        private readonly object _sync = new object();
        private volatile bool _stopping;
        private Task _listenerTask;

        public KnightVpnServicePipeServer(KnightVpnServiceHost host)
        {
            _host = host ?? throw new ArgumentNullException("host");
        }

        public void Start()
        {
            lock (_sync)
            {
                if (_listenerTask != null && !_listenerTask.IsCompleted)
                    return;
                _stopping = false;
                _listenerTask = Task.Run((Action)ListenLoop);
            }
        }

        public void Stop()
        {
            _stopping = true;
            try
            {
                using (NamedPipeClientStream wake = new NamedPipeClientStream(
                    ".",
                    KnightVpnServiceProtocol.PipeName,
                    PipeDirection.InOut,
                    PipeOptions.None))
                {
                    wake.Connect(300);
                }
            }
            catch { }

            Task listener;
            lock (_sync) listener = _listenerTask;
            if (listener != null)
            {
                try { listener.Wait(3000); } catch { }
            }
        }

        private void ListenLoop()
        {
            while (!_stopping)
            {
                try
                {
                    using (NamedPipeServerStream pipe = CreateServer())
                    {
                        pipe.WaitForConnection();
                        if (_stopping) return;
                        HandleClient(pipe);
                    }
                }
                catch
                {
                    if (_stopping) return;
                    Thread.Sleep(250);
                }
            }
        }

        private NamedPipeServerStream CreateServer()
        {
            PipeSecurity security = new PipeSecurity();
            SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            SecurityIdentifier authenticated = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
            security.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(admins, PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(authenticated, PipeAccessRights.ReadWrite, AccessControlType.Allow));

            return new NamedPipeServerStream(
                KnightVpnServiceProtocol.PipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.None,
                64 * 1024,
                64 * 1024,
                security);
        }

        private void HandleClient(NamedPipeServerStream pipe)
        {
            KnightVpnServiceResponse response;
            string callerSid = GetCallerSid(pipe);
            try
            {
                uint clientPid;
                if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out clientPid) || clientPid == 0)
                    throw new UnauthorizedAccessException("KnightVPN Service accepts only local desktop clients.");

                KnightVpnServiceRequest request = KnightVpnServiceProtocol.ReadRequest(pipe);
                response = Dispatch(request, callerSid);
            }
            catch (Exception ex)
            {
                response = new KnightVpnServiceResponse
                {
                    Succeeded = false,
                    Error = ex.GetType().Name + ": " + ex.Message,
                    Status = _host.GetStatus()
                };
            }

            try { KnightVpnServiceProtocol.WriteResponse(pipe, response); }
            catch { }
        }

        private KnightVpnServiceResponse Dispatch(KnightVpnServiceRequest request, string callerSid)
        {
            if (request == null)
                return Fail("Empty KnightVPN service request.");

            switch (request.Command)
            {
                case KnightVpnServiceCommand.Ping:
                    return new KnightVpnServiceResponse { Succeeded = true, Status = _host.GetStatus() };
                case KnightVpnServiceCommand.Connect:
                    return _host.Start(request.Connection, callerSid);
                case KnightVpnServiceCommand.Disconnect:
                    return _host.Stop(callerSid);
                case KnightVpnServiceCommand.GetStatus:
                    return new KnightVpnServiceResponse { Succeeded = true, Status = _host.GetStatus() };
                case KnightVpnServiceCommand.GetLog:
                    int next;
                    string text = _host.GetLog(request.LogOffset, out next);
                    return new KnightVpnServiceResponse
                    {
                        Succeeded = true,
                        Status = _host.GetStatus(),
                        LogText = text,
                        NextLogOffset = next
                    };
                case KnightVpnServiceCommand.ClearLog:
                    if (!_host.ClearLog(callerSid))
                        return Fail("The active KnightVPN tunnel is owned by another Windows user session.");
                    return new KnightVpnServiceResponse { Succeeded = true, Status = _host.GetStatus(), NextLogOffset = 0 };
                default:
                    return Fail("Unsupported KnightVPN service command: " + request.Command.ToString());
            }
        }

        private string GetCallerSid(NamedPipeServerStream pipe)
        {
            string sid = string.Empty;
            try
            {
                pipe.RunAsClient(delegate
                {
                    using (WindowsIdentity identity = WindowsIdentity.GetCurrent(true))
                    {
                        if (identity != null && identity.User != null)
                            sid = identity.User.Value;
                    }
                });
            }
            catch { }
            return sid;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetNamedPipeClientProcessId(SafePipeHandle Pipe, out uint ClientProcessId);

        private KnightVpnServiceResponse Fail(string error)
        {
            return new KnightVpnServiceResponse
            {
                Succeeded = false,
                Error = error ?? "KnightVPN service error.",
                Status = _host.GetStatus()
            };
        }
    }
}
