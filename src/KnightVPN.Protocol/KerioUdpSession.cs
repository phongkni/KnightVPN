using System;
using System.Net;
using System.Net.Sockets;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Owns one persistent IPv4 UDP socket for a Kerio VPN session. Keeping
    /// the same local UDP endpoint after secret registration is required for
    /// NAT traversal and subsequent data/keepalive datagrams.
    /// </summary>
    public sealed class KerioUdpSession : IDisposable
    {
        private Socket _socket;

        private KerioUdpSession(Socket socket, IPEndPoint remote)
        {
            _socket = socket;
            RemoteEndPoint = remote;
            IPEndPoint local = socket.LocalEndPoint as IPEndPoint;
            LocalPort = local == null ? 0 : local.Port;
        }

        public IPEndPoint RemoteEndPoint { get; private set; }
        public int LocalPort { get; private set; }

        public static KerioUdpSession Open(IPEndPoint remote)
        {
            if (remote == null)
                throw new ArgumentNullException("remote");
            if (remote.AddressFamily != AddressFamily.InterNetwork)
                throw new NotSupportedException("The current research client supports Kerio IPv4 UDP endpoints only.");

            Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                socket.Bind(new IPEndPoint(IPAddress.Any, 0));
                socket.Connect(remote);
                return new KerioUdpSession(socket, remote);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        public int Send(byte[] datagram)
        {
            if (_socket == null)
                throw new ObjectDisposedException("KerioUdpSession");
            if (datagram == null)
                throw new ArgumentNullException("datagram");
            return _socket.Send(datagram);
        }

        public bool TryReceive(int timeoutMilliseconds, out byte[] datagram)
        {
            if (_socket == null)
                throw new ObjectDisposedException("KerioUdpSession");
            if (timeoutMilliseconds < 1)
                timeoutMilliseconds = 1;

            datagram = null;
            _socket.ReceiveTimeout = timeoutMilliseconds;
            byte[] buffer = new byte[65535];
            try
            {
                int received = _socket.Receive(buffer);
                if (received <= 0)
                    return false;

                datagram = new byte[received];
                Buffer.BlockCopy(buffer, 0, datagram, 0, received);
                return true;
            }
            catch (SocketException ex)
            {
                if (ex.SocketErrorCode == SocketError.TimedOut ||
                    ex.SocketErrorCode == SocketError.WouldBlock)
                    return false;
                throw;
            }
            finally
            {
                Array.Clear(buffer, 0, buffer.Length);
            }
        }

        public void Dispose()
        {
            if (_socket != null)
            {
                try { _socket.Close(); }
                catch { }
                _socket = null;
            }
        }
    }
}
