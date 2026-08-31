using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Implements only the initial UDP endpoint/secret handshake used by the
    /// Kerio 9.6.1 VPN core after R_IPCONFIG. It does not encrypt or carry IP
    /// packets yet.
    ///
    /// Official 9.6.1 client wire format recovered from the Linux client:
    ///   5-byte header: 4B 00 01 00 00
    ///   128-byte per-session secret from R_IPCONFIG offset 0x11B
    /// Total UDP datagram length: 133 bytes (0x85).
    /// The client sends immediately and retries about every 3 seconds until
    /// the TLS control channel reports SECRET_RECEIVED (type 0x07).
    /// </summary>
    public static class KerioUdpSecretHandshake
    {
        public const int SecretLength = 0x80;
        public const int HeaderLength = 5;
        public const int DatagramLength = HeaderLength + SecretLength;
        public const int OfficialRetryIntervalMilliseconds = 3000;

        public static byte[] BuildDatagram(byte[] secret)
        {
            if (secret == null)
                throw new ArgumentNullException("secret");
            if (secret.Length != SecretLength)
                throw new ArgumentException("Kerio UDP secret must be exactly 128 bytes.", "secret");

            byte[] datagram = new byte[DatagramLength];
            datagram[0] = KerioProtocol.Magic; // 0x4B
            datagram[1] = 0x00;
            datagram[2] = 0x01;
            datagram[3] = 0x00;
            datagram[4] = 0x00;
            Buffer.BlockCopy(secret, 0, datagram, HeaderLength, secret.Length);
            return datagram;
        }

        public static KerioUdpSecretHandshakeResult Run(
            KerioTlsConnection controlConnection,
            IPEndPoint remoteEndPoint,
            byte[] secret,
            int maxAttempts,
            int retryIntervalMilliseconds)
        {
            if (controlConnection == null)
                throw new ArgumentNullException("controlConnection");
            if (remoteEndPoint == null)
                throw new ArgumentNullException("remoteEndPoint");
            if (remoteEndPoint.AddressFamily != AddressFamily.InterNetwork)
                throw new NotSupportedException("Phase 4 UDP discovery currently supports Kerio IPv4 endpoints only.");
            if (secret == null || secret.Length != SecretLength)
                throw new ArgumentException("Kerio UDP secret must be exactly 128 bytes.", "secret");
            if (maxAttempts < 1) maxAttempts = 1;
            if (maxAttempts > 10) maxAttempts = 10;
            if (retryIntervalMilliseconds < 500) retryIntervalMilliseconds = 500;
            if (retryIntervalMilliseconds > 10000) retryIntervalMilliseconds = 10000;

            KerioUdpSecretHandshakeResult result = new KerioUdpSecretHandshakeResult();
            result.RemoteAddress = remoteEndPoint.Address.ToString();
            result.RemotePort = remoteEndPoint.Port;
            result.DatagramLength = DatagramLength;
            result.SafeHeaderHex = "4B00010000";

            byte[] datagram = BuildDatagram(secret);
            try
            {
                using (Socket udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    udp.Bind(new IPEndPoint(IPAddress.Any, 0));
                    udp.Connect(remoteEndPoint);

                    IPEndPoint local = udp.LocalEndPoint as IPEndPoint;
                    if (local != null)
                        result.LocalPort = local.Port;

                    for (int attempt = 1; attempt <= maxAttempts && !result.SecretReceived && !result.ServerRejected; attempt++)
                    {
                        int sent = udp.Send(datagram);
                        result.DatagramsSent++;
                        result.LastDatagramBytesSent = sent;

                        Stopwatch wait = Stopwatch.StartNew();
                        while (wait.ElapsedMilliseconds < retryIntervalMilliseconds &&
                               !result.SecretReceived &&
                               !result.ServerRejected)
                        {
                            int remaining = retryIntervalMilliseconds - (int)wait.ElapsedMilliseconds;
                            if (remaining < 200)
                                remaining = 200;
                            controlConnection.SetReceiveTimeout(remaining);

                            KerioProtocol.Frame frame;
                            try
                            {
                                frame = controlConnection.Receive();
                            }
                            catch (EndOfStreamException)
                            {
                                result.ControlConnectionClosed = true;
                                return result;
                            }
                            catch (IOException ex)
                            {
                                if (KerioTlsConnection.IsReadTimeout(ex))
                                    break;
                                throw;
                            }

                            KerioCapturedFrame captured = KerioCapturedFrame.Create(frame);
                            result.ControlFrames.Add(captured);

                            if (frame.Type == (byte)KerioProtocol.MessageType.SecretReceived)
                            {
                                result.SecretReceived = true;
                                result.SecretReceivedPayloadLength = frame.Payload == null ? 0 : frame.Payload.Length;
                                break;
                            }

                            if (frame.Type == (byte)KerioProtocol.MessageType.Error)
                            {
                                result.ServerRejected = true;
                                result.ErrorPayloadHex = KerioProtocol.ToHex(frame.Payload);
                                break;
                            }
                        }
                    }
                }
            }
            finally
            {
                Array.Clear(datagram, 0, datagram.Length);
            }

            return result;
        }
    }

    public sealed class KerioUdpSecretHandshakeResult
    {
        public KerioUdpSecretHandshakeResult()
        {
            ControlFrames = new List<KerioCapturedFrame>();
        }

        public string RemoteAddress { get; set; }
        public int RemotePort { get; set; }
        public int LocalPort { get; set; }
        public int DatagramLength { get; set; }
        public string SafeHeaderHex { get; set; }
        public int DatagramsSent { get; set; }
        public int LastDatagramBytesSent { get; set; }
        public bool SecretReceived { get; set; }
        public int SecretReceivedPayloadLength { get; set; }
        public bool ServerRejected { get; set; }
        public string ErrorPayloadHex { get; set; }
        public bool ControlConnectionClosed { get; set; }
        public List<KerioCapturedFrame> ControlFrames { get; private set; }
    }
}
