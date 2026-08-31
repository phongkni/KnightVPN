using System;
using System.Security.Cryptography;

namespace KnightVPN.Protocol
{
    public sealed class KerioDecryptedIpv4Packet
    {
        public byte CipherSlot { get; set; }
        public uint PacketSequence { get; set; }
        public bool ChecksumPresent { get; set; }
        public bool ChecksumValid { get; set; }
        public byte[] IpPacket { get; set; }
    }

    /// <summary>
    /// DATA-channel encoder/decoder used by the first Wintun forwarding phase.
    /// Outbound protocol-v4 plaintext is EtherType + IPv4 + BE32 sequence +
    /// LE16 Kerio checksum. Inbound Kerio 9.6.1 may use sequence-only or
    /// sequence+checksum; both forms are accepted after AES-GCM authentication.
    /// </summary>
    public static class KerioUdpDataChannel
    {
        public static byte[] EncryptIpv4(
            byte[] sessionKey,
            byte cipherSlot,
            byte[] ipPacket,
            uint packetSequence,
            out ushort kerioChecksum)
        {
            ValidateIpv4Packet(ipPacket);
            if (sessionKey == null || sessionKey.Length != 16)
                throw new ArgumentException("A 16-byte AES session key is required.", "sessionKey");
            if (packetSequence == 0)
                throw new ArgumentOutOfRangeException("packetSequence", "Kerio packet sequence must be non-zero.");

            byte[] plaintext = null;
            byte[] iv = null;
            byte[] ciphertext = null;
            byte[] tag = null;
            byte[] datagram = null;

            try
            {
                plaintext = new byte[2 + ipPacket.Length + 4 + 2];
                plaintext[0] = 0x08;
                plaintext[1] = 0x00;
                Buffer.BlockCopy(ipPacket, 0, plaintext, 2, ipPacket.Length);

                int sequenceOffset = 2 + ipPacket.Length;
                WriteUInt32BigEndian(plaintext, sequenceOffset, packetSequence);
                kerioChecksum = KerioUdpDataProtocol.ComputeKerioChecksum(plaintext, 0, plaintext.Length - 2);
                WriteUInt16LittleEndian(plaintext, plaintext.Length - 2, kerioChecksum);

                iv = new byte[KerioUdpDataProtocol.GcmIvLength];
                using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                    rng.GetBytes(iv);

                KerioAesGcmCng.Encrypt(sessionKey, iv, plaintext, out ciphertext, out tag);

                datagram = new byte[
                    KerioUdpDataProtocol.DataOuterHeaderLength +
                    KerioUdpDataProtocol.GcmWireOverhead +
                    ciphertext.Length];
                datagram[0] = KerioProtocol.Magic;
                datagram[1] = KerioUdpDataProtocol.ProtocolId;
                datagram[2] = KerioUdpDataProtocol.TypeData;
                datagram[3] = cipherSlot;
                Buffer.BlockCopy(iv, 0, datagram, 4, iv.Length);
                Buffer.BlockCopy(tag, 0, datagram, 4 + iv.Length, tag.Length);
                Buffer.BlockCopy(ciphertext, 0, datagram, 4 + iv.Length + tag.Length, ciphertext.Length);
                return datagram;
            }
            finally
            {
                Clear(plaintext);
                Clear(iv);
                Clear(ciphertext);
                Clear(tag);
            }
        }

        public static bool TryDecryptIpv4(
            byte[] datagram,
            byte[] sessionKey,
            out KerioDecryptedIpv4Packet packet,
            out string error)
        {
            packet = null;
            error = null;

            if (datagram == null || datagram.Length < 4 + 12 + 16 + 2 + 20 + 4)
            {
                error = "DATA datagram is too short.";
                return false;
            }
            if (datagram[0] != KerioProtocol.Magic ||
                datagram[1] != KerioUdpDataProtocol.ProtocolId ||
                datagram[2] != KerioUdpDataProtocol.TypeData)
            {
                error = "Datagram is not Kerio UDP DATA.";
                return false;
            }
            if (sessionKey == null || sessionKey.Length != 16)
            {
                error = "No valid AES session key is available.";
                return false;
            }

            int ciphertextLength = datagram.Length - 4 - 12 - 16;
            byte[] iv = new byte[12];
            byte[] tag = new byte[16];
            byte[] ciphertext = new byte[ciphertextLength];
            byte[] plaintext = null;

            try
            {
                Buffer.BlockCopy(datagram, 4, iv, 0, iv.Length);
                Buffer.BlockCopy(datagram, 4 + iv.Length, tag, 0, tag.Length);
                Buffer.BlockCopy(datagram, 4 + iv.Length + tag.Length, ciphertext, 0, ciphertext.Length);

                int status;
                if (!KerioAesGcmCng.TryDecrypt(sessionKey, iv, tag, ciphertext, out plaintext, out status))
                {
                    error = "AES-GCM authentication/decryption failed: " + KerioAesGcmCng.FormatStatus(status) + ".";
                    return false;
                }

                if (plaintext.Length < 2 + 20 + 4)
                {
                    error = "Decrypted DATA is too short for EtherType + IPv4 + sequence.";
                    return false;
                }
                if (plaintext[0] != 0x08 || plaintext[1] != 0x00)
                {
                    error = string.Format("Unsupported EtherType 0x{0:X2}{1:X2}; Phase 7 forwards IPv4 only.", plaintext[0], plaintext[1]);
                    return false;
                }

                int ipOffset = 2;
                if ((plaintext[ipOffset] >> 4) != 4)
                {
                    error = "Decrypted DATA does not contain an IPv4 packet.";
                    return false;
                }

                int ipTotalLength = ReadUInt16BigEndian(plaintext, ipOffset + 2);
                if (ipTotalLength < 20 || ipOffset + ipTotalLength > plaintext.Length)
                {
                    error = "Decrypted IPv4 total length is invalid.";
                    return false;
                }

                int trailerOffset = ipOffset + ipTotalLength;
                int trailerLength = plaintext.Length - trailerOffset;
                if (trailerLength != 4 && trailerLength != 6)
                {
                    error = "Unsupported Kerio DATA trailer length: " + trailerLength + ".";
                    return false;
                }

                uint packetSequence = ReadUInt32BigEndian(plaintext, trailerOffset);
                bool checksumPresent = trailerLength == 6;
                bool checksumValid = true;
                if (checksumPresent)
                {
                    ushort received = ReadUInt16LittleEndian(plaintext, trailerOffset + 4);
                    ushort calculated = KerioUdpDataProtocol.ComputeKerioChecksum(plaintext, 0, plaintext.Length - 2);
                    checksumValid = received == calculated;
                    if (!checksumValid)
                    {
                        error = string.Format("Kerio DATA checksum mismatch: received 0x{0:X4}, calculated 0x{1:X4}.", received, calculated);
                        return false;
                    }
                }

                byte[] ipPacket = new byte[ipTotalLength];
                Buffer.BlockCopy(plaintext, ipOffset, ipPacket, 0, ipPacket.Length);
                packet = new KerioDecryptedIpv4Packet
                {
                    CipherSlot = datagram[3],
                    PacketSequence = packetSequence,
                    ChecksumPresent = checksumPresent,
                    ChecksumValid = checksumValid,
                    IpPacket = ipPacket
                };
                return true;
            }
            finally
            {
                Clear(iv);
                Clear(tag);
                Clear(ciphertext);
                Clear(plaintext);
            }
        }

        /// <summary>
        /// Copies exactly the IPv4 total-length bytes reported by Windows and
        /// repairs the IPv4/ICMP checksums if needed. This removes any possible
        /// receive-ring padding and protects the Phase 7 test from checksum
        /// offload/incomplete-checksum differences between Windows builds.
        /// </summary>
        public static byte[] PrepareIpv4ForTunnel(
            byte[] packet,
            out bool ipv4ChecksumRepaired,
            out bool icmpChecksumRepaired)
        {
            ValidateIpv4Packet(packet);
            ipv4ChecksumRepaired = false;
            icmpChecksumRepaired = false;

            int headerLength = (packet[0] & 0x0F) * 4;
            int totalLength = ReadUInt16BigEndian(packet, 2);
            if (headerLength < 20 || headerLength > totalLength)
                throw new ArgumentException("The IPv4 header length is invalid.", "packet");

            byte[] copy = new byte[totalLength];
            Buffer.BlockCopy(packet, 0, copy, 0, totalLength);

            ushort originalIpChecksum = ReadUInt16BigEndianU16(copy, 10);
            copy[10] = 0;
            copy[11] = 0;
            ushort calculatedIpChecksum = ComputeInternetChecksum(copy, 0, headerLength);
            WriteUInt16BigEndian(copy, 10, calculatedIpChecksum);
            ipv4ChecksumRepaired = originalIpChecksum != calculatedIpChecksum;

            if (copy[9] == 1 && totalLength >= headerLength + 8)
            {
                int icmpOffset = headerLength;
                int icmpLength = totalLength - headerLength;
                ushort originalIcmpChecksum = ReadUInt16BigEndianU16(copy, icmpOffset + 2);
                copy[icmpOffset + 2] = 0;
                copy[icmpOffset + 3] = 0;
                ushort calculatedIcmpChecksum = ComputeInternetChecksum(copy, icmpOffset, icmpLength);
                WriteUInt16BigEndian(copy, icmpOffset + 2, calculatedIcmpChecksum);
                icmpChecksumRepaired = originalIcmpChecksum != calculatedIcmpChecksum;
            }

            return copy;
        }

        public static bool TryGetIcmpEchoRequest(
            byte[] packet,
            out string sourceIp,
            out string destinationIp,
            out ushort identifier,
            out ushort sequence,
            out int totalLength,
            out byte ttl)
        {
            sourceIp = string.Empty;
            destinationIp = string.Empty;
            identifier = 0;
            sequence = 0;
            totalLength = 0;
            ttl = 0;

            if (!IsIpv4(packet))
                return false;

            int headerLength = (packet[0] & 0x0F) * 4;
            if (headerLength < 20 || packet.Length < headerLength + 8)
                return false;

            totalLength = ReadUInt16BigEndian(packet, 2);
            if (totalLength < headerLength + 8 || totalLength > packet.Length)
                return false;
            if (packet[9] != 1)
                return false;

            int icmpOffset = headerLength;
            if (packet[icmpOffset] != 8 || packet[icmpOffset + 1] != 0)
                return false;

            sourceIp = GetIpv4Source(packet);
            destinationIp = GetIpv4Destination(packet);
            identifier = ReadUInt16BigEndianU16(packet, icmpOffset + 4);
            sequence = ReadUInt16BigEndianU16(packet, icmpOffset + 6);
            ttl = packet[8];
            return true;
        }

        public static bool IsIpv4(byte[] packet)
        {
            return packet != null && packet.Length >= 20 && (packet[0] >> 4) == 4;
        }

        public static string GetIpv4Source(byte[] packet)
        {
            ValidateIpv4Packet(packet);
            return string.Format("{0}.{1}.{2}.{3}", packet[12], packet[13], packet[14], packet[15]);
        }

        public static string GetIpv4Destination(byte[] packet)
        {
            ValidateIpv4Packet(packet);
            return string.Format("{0}.{1}.{2}.{3}", packet[16], packet[17], packet[18], packet[19]);
        }

        public static bool IsAddressInSubnet(string address, string subnetBaseAddress, string subnetMask)
        {
            uint value = ParseIpv4(address);
            uint source = ParseIpv4(subnetBaseAddress);
            uint mask = ParseIpv4(subnetMask);
            return (value & mask) == (source & mask);
        }

        private static void ValidateIpv4Packet(byte[] packet)
        {
            if (packet == null || packet.Length < 20)
                throw new ArgumentException("An IPv4 packet of at least 20 bytes is required.", "packet");
            if ((packet[0] >> 4) != 4)
                throw new ArgumentException("Phase 7 supports IPv4 packets only.", "packet");
            int totalLength = ReadUInt16BigEndian(packet, 2);
            if (totalLength < 20 || totalLength > packet.Length)
                throw new ArgumentException("The IPv4 total-length field is invalid.", "packet");
        }

        private static uint ParseIpv4(string value)
        {
            System.Net.IPAddress ip;
            if (!System.Net.IPAddress.TryParse(value, out ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                throw new ArgumentException("Invalid IPv4 address: " + value + ".");
            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        private static int ReadUInt16BigEndian(byte[] bytes, int offset)
        {
            return (bytes[offset] << 8) | bytes[offset + 1];
        }

        private static ushort ReadUInt16BigEndianU16(byte[] bytes, int offset)
        {
            return (ushort)((bytes[offset] << 8) | bytes[offset + 1]);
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

        private static ushort ReadUInt16LittleEndian(byte[] bytes, int offset)
        {
            return (ushort)(bytes[offset] | (bytes[offset + 1] << 8));
        }

        private static uint ReadUInt32BigEndian(byte[] bytes, int offset)
        {
            return ((uint)bytes[offset] << 24) |
                   ((uint)bytes[offset + 1] << 16) |
                   ((uint)bytes[offset + 2] << 8) |
                   bytes[offset + 3];
        }

        private static void WriteUInt16LittleEndian(byte[] bytes, int offset, ushort value)
        {
            bytes[offset] = (byte)value;
            bytes[offset + 1] = (byte)(value >> 8);
        }

        private static void WriteUInt16BigEndian(byte[] bytes, int offset, ushort value)
        {
            bytes[offset] = (byte)(value >> 8);
            bytes[offset + 1] = (byte)value;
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
