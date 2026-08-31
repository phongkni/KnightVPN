using System;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Builds one synthetic Kerio protocol-v4 encrypted IPv4/ICMP Echo packet.
    /// This mirrors the outgoing 9.6.1 Linux-client path recovered from the
    /// official client: EtherType + L3 packet + BE32 sequence + LE16 Kerio
    /// checksum are AES-128-GCM encrypted; Ethernet destination/source MACs are
    /// not present on the UDP wire.
    /// </summary>
    public sealed class KerioEncryptedProbePacket : IDisposable
    {
        private byte[] _datagram;

        internal KerioEncryptedProbePacket(byte[] datagram)
        {
            _datagram = datagram;
        }

        public string SourceIp { get; internal set; }
        public string TargetIp { get; internal set; }
        public byte CipherSlot { get; internal set; }
        public uint PacketSequence { get; internal set; }
        public ushort IcmpIdentifier { get; internal set; }
        public ushort IcmpSequence { get; internal set; }
        public ushort KerioChecksum { get; internal set; }
        public int PlaintextLength { get; internal set; }
        public int CiphertextLength { get; internal set; }
        public int DatagramLength { get; internal set; }
        public string SafeOuterHeaderHex { get; internal set; }

        public byte[] GetDatagramForSend()
        {
            if (_datagram == null)
                throw new ObjectDisposedException("KerioEncryptedProbePacket");
            return (byte[])_datagram.Clone();
        }

        public void Dispose()
        {
            if (_datagram != null)
            {
                Array.Clear(_datagram, 0, _datagram.Length);
                _datagram = null;
            }
        }
    }

    public static class KerioEncryptedProbe
    {
        private const ushort EtherTypeIpv4 = 0x0800;
        private const byte IpProtocolIcmp = 1;
        private const int Ipv4HeaderLength = 20;
        private const int IcmpHeaderLength = 8;
        private static readonly byte[] ProbePayload = Encoding.ASCII.GetBytes("KVPN-P6!");

        public static string ResolveTarget(string assignedIp, string subnetMask, string requestedTarget, out bool autoSelected)
        {
            IPAddress source = ParseIpv4(assignedIp, "assigned VPN IPv4");
            IPAddress maskAddress = ParseIpv4(subnetMask, "VPN subnet mask");
            uint sourceValue = ToUInt32(source);
            uint maskValue = ToUInt32(maskAddress);
            uint network = sourceValue & maskValue;
            uint broadcast = network | ~maskValue;

            if (!string.IsNullOrWhiteSpace(requestedTarget))
            {
                IPAddress target = ParseIpv4(requestedTarget.Trim(), "probe target");
                uint targetValue = ToUInt32(target);
                ValidateTarget(sourceValue, targetValue, network, broadcast);
                autoSelected = false;
                return target.ToString();
            }

            if (broadcast <= network + 1U)
                throw new InvalidOperationException("The assigned VPN subnet has no usable host address for an automatic Phase 6 probe target.");

            uint candidate = network + 1U;
            if (candidate == sourceValue)
                candidate++;
            if (candidate >= broadcast)
                throw new InvalidOperationException("Could not choose an automatic same-subnet Phase 6 probe target.");

            ValidateTarget(sourceValue, candidate, network, broadcast);
            autoSelected = true;
            return FromUInt32(candidate).ToString();
        }

        public static KerioEncryptedProbePacket BuildIcmpEcho(
            byte[] sessionKey,
            byte cipherSlot,
            string sourceIp,
            string targetIp,
            uint packetSequence)
        {
            if (sessionKey == null || sessionKey.Length != 16)
                throw new ArgumentException("A 16-byte AES session key is required.", "sessionKey");
            if (packetSequence == 0)
                throw new ArgumentOutOfRangeException("packetSequence", "Kerio protocol-v4 packet sequence must be non-zero for the initial probe.");

            IPAddress source = ParseIpv4(sourceIp, "source IPv4");
            IPAddress target = ParseIpv4(targetIp, "target IPv4");
            ushort icmpIdentifier = RandomUInt16NonZero();
            const ushort icmpSequence = 1;

            byte[] icmp = null;
            byte[] ipPacket = null;
            byte[] plaintext = null;
            byte[] iv = null;
            byte[] ciphertext = null;
            byte[] tag = null;
            byte[] datagram = null;

            try
            {
                icmp = BuildIcmpEchoMessage(icmpIdentifier, icmpSequence);
                ipPacket = BuildIpv4Packet(source, target, icmp);

                // The official AES implementation skips Ethernet MAC bytes 0..11.
                // The CNG plaintext therefore starts with Ethernet EtherType at
                // logical Ethernet offset 12.
                plaintext = new byte[2 + ipPacket.Length + 4 + 2];
                plaintext[0] = 0x08;
                plaintext[1] = 0x00;
                Buffer.BlockCopy(ipPacket, 0, plaintext, 2, ipPacket.Length);

                int sequenceOffset = 2 + ipPacket.Length;
                WriteUInt32BigEndian(plaintext, sequenceOffset, packetSequence);

                ushort kerioChecksum = KerioUdpDataProtocol.ComputeKerioChecksum(plaintext, 0, plaintext.Length - 2);
                WriteUInt16LittleEndian(plaintext, plaintext.Length - 2, kerioChecksum);

                iv = new byte[KerioUdpDataProtocol.GcmIvLength];
                using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                    rng.GetBytes(iv);

                KerioAesGcmCng.Encrypt(sessionKey, iv, plaintext, out ciphertext, out tag);

                datagram = new byte[
                    KerioUdpDataProtocol.DataOuterHeaderLength +
                    KerioUdpDataProtocol.GcmIvLength +
                    KerioUdpDataProtocol.GcmTagLength +
                    ciphertext.Length];

                datagram[0] = KerioProtocol.Magic;
                datagram[1] = KerioUdpDataProtocol.ProtocolId;
                datagram[2] = KerioUdpDataProtocol.TypeData;
                datagram[3] = cipherSlot;
                Buffer.BlockCopy(iv, 0, datagram, 4, iv.Length);
                Buffer.BlockCopy(tag, 0, datagram, 4 + iv.Length, tag.Length);
                Buffer.BlockCopy(ciphertext, 0, datagram, 4 + iv.Length + tag.Length, ciphertext.Length);

                KerioEncryptedProbePacket result = new KerioEncryptedProbePacket(datagram);
                datagram = null; // ownership transferred
                result.SourceIp = source.ToString();
                result.TargetIp = target.ToString();
                result.CipherSlot = cipherSlot;
                result.PacketSequence = packetSequence;
                result.IcmpIdentifier = icmpIdentifier;
                result.IcmpSequence = icmpSequence;
                result.KerioChecksum = kerioChecksum;
                result.PlaintextLength = plaintext.Length;
                result.CiphertextLength = ciphertext.Length;
                result.DatagramLength = KerioUdpDataProtocol.DataOuterHeaderLength + KerioUdpDataProtocol.GcmWireOverhead + ciphertext.Length;
                result.SafeOuterHeaderHex = string.Format("4B0000{0:X2}", cipherSlot);
                return result;
            }
            finally
            {
                Clear(icmp);
                Clear(ipPacket);
                Clear(plaintext);
                Clear(iv);
                Clear(ciphertext);
                Clear(tag);
                Clear(datagram);
            }
        }

        private static byte[] BuildIcmpEchoMessage(ushort identifier, ushort sequence)
        {
            byte[] message = new byte[IcmpHeaderLength + ProbePayload.Length];
            message[0] = 8; // Echo Request
            message[1] = 0;
            message[2] = 0;
            message[3] = 0;
            WriteUInt16BigEndian(message, 4, identifier);
            WriteUInt16BigEndian(message, 6, sequence);
            Buffer.BlockCopy(ProbePayload, 0, message, IcmpHeaderLength, ProbePayload.Length);
            ushort checksum = ComputeInternetChecksum(message, 0, message.Length);
            WriteUInt16BigEndian(message, 2, checksum);
            return message;
        }

        private static byte[] BuildIpv4Packet(IPAddress source, IPAddress target, byte[] payload)
        {
            int totalLength = Ipv4HeaderLength + payload.Length;
            byte[] packet = new byte[totalLength];
            packet[0] = 0x45; // IPv4, IHL=5
            packet[1] = 0x00;
            WriteUInt16BigEndian(packet, 2, (ushort)totalLength);
            WriteUInt16BigEndian(packet, 4, RandomUInt16NonZero());
            packet[6] = 0x40; // Don't Fragment
            packet[7] = 0x00;
            packet[8] = 64;
            packet[9] = IpProtocolIcmp;
            packet[10] = 0;
            packet[11] = 0;
            Buffer.BlockCopy(source.GetAddressBytes(), 0, packet, 12, 4);
            Buffer.BlockCopy(target.GetAddressBytes(), 0, packet, 16, 4);
            ushort headerChecksum = ComputeInternetChecksum(packet, 0, Ipv4HeaderLength);
            WriteUInt16BigEndian(packet, 10, headerChecksum);
            Buffer.BlockCopy(payload, 0, packet, Ipv4HeaderLength, payload.Length);
            return packet;
        }

        private static ushort ComputeInternetChecksum(byte[] data, int offset, int count)
        {
            uint sum = 0;
            int i = 0;
            while (i + 1 < count)
            {
                sum += (uint)((data[offset + i] << 8) | data[offset + i + 1]);
                i += 2;
            }
            if (i < count)
                sum += (uint)(data[offset + i] << 8);
            while ((sum >> 16) != 0)
                sum = (sum & 0xFFFFU) + (sum >> 16);
            return (ushort)(~sum & 0xFFFFU);
        }

        private static IPAddress ParseIpv4(string value, string name)
        {
            IPAddress address;
            if (!IPAddress.TryParse(value, out address) || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                throw new ArgumentException("Invalid " + name + ": " + value + ".");
            return address;
        }

        private static void ValidateTarget(uint source, uint target, uint network, uint broadcast)
        {
            uint mask = ~(broadcast ^ network);
            if ((target & mask) != network)
                throw new ArgumentException("Phase 6 probe target must be in the same subnet as the assigned VPN IPv4 address.");
            if (target <= network || target >= broadcast)
                throw new ArgumentException("Phase 6 probe target must be a usable host inside the assigned VPN subnet.");
            if (target == source)
                throw new ArgumentException("Phase 6 probe target cannot be the assigned VPN IPv4 address itself.");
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

        private static ushort RandomUInt16NonZero()
        {
            byte[] b = new byte[2];
            try
            {
                using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                {
                    do { rng.GetBytes(b); }
                    while (b[0] == 0 && b[1] == 0);
                }
                return (ushort)((b[0] << 8) | b[1]);
            }
            finally
            {
                Clear(b);
            }
        }

        private static void WriteUInt16BigEndian(byte[] bytes, int offset, ushort value)
        {
            bytes[offset] = (byte)(value >> 8);
            bytes[offset + 1] = (byte)value;
        }

        private static void WriteUInt16LittleEndian(byte[] bytes, int offset, ushort value)
        {
            bytes[offset] = (byte)value;
            bytes[offset + 1] = (byte)(value >> 8);
        }

        private static void WriteUInt32BigEndian(byte[] bytes, int offset, uint value)
        {
            bytes[offset] = (byte)(value >> 24);
            bytes[offset + 1] = (byte)(value >> 16);
            bytes[offset + 2] = (byte)(value >> 8);
            bytes[offset + 3] = (byte)value;
        }

        private static void Clear(byte[] bytes)
        {
            if (bytes != null)
                Array.Clear(bytes, 0, bytes.Length);
        }
    }
}
