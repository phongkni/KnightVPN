using System;
using System.Net;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Safe parser for Kerio VPN UDP datagrams recovered from the 9.6.1
    /// client. Phase 6 decrypts received DATA packets and is also used to validate the
    /// single controlled encrypted probe built by KerioEncryptedProbe.
    /// </summary>
    public static class KerioUdpDataProtocol
    {
        public const byte ProtocolId = 0x00;
        public const byte TypeData = 0x00;
        public const byte TypeConnect = 0x01;
        public const byte TypeKeepAlive = 0x02;
        public const int DataOuterHeaderLength = 4;
        public const int KeepAliveDatagramLength = 5;
        public const int GcmIvLength = 12;
        public const int GcmTagLength = 16;
        public const int GcmWireOverhead = GcmIvLength + GcmTagLength;

        public static byte[] BuildKeepAliveDatagram()
        {
            return new byte[] { KerioProtocol.Magic, ProtocolId, TypeKeepAlive, 0x00, 0x00 };
        }

        public static KerioUdpDatagramInfo Inspect(byte[] datagram, byte[] sessionKey)
        {
            KerioUdpDatagramInfo info = new KerioUdpDatagramInfo();
            datagram = datagram ?? new byte[0];
            info.DatagramLength = datagram.Length;
            info.SafeHeaderHex = KerioProtocol.ToHexPreview(datagram, Math.Min(datagram.Length, 5)).ToUpperInvariant();

            if (datagram.Length < 3 || datagram[0] != KerioProtocol.Magic || datagram[1] != ProtocolId)
            {
                info.Kind = KerioUdpDatagramKind.Unknown;
                info.Description = "Not a recognized Kerio UDP datagram.";
                return info;
            }

            switch (datagram[2])
            {
                case TypeData:
                    info.Kind = KerioUdpDatagramKind.Data;
                    info.Description = "Encrypted DATA";
                    InspectData(datagram, sessionKey, info);
                    break;

                case TypeConnect:
                    info.Kind = KerioUdpDatagramKind.Connect;
                    info.Description = "CONNECT / secret registration";
                    break;

                case TypeKeepAlive:
                    info.Kind = KerioUdpDatagramKind.KeepAlive;
                    info.Description = "UDP KEEPALIVE";
                    break;

                default:
                    info.Kind = KerioUdpDatagramKind.Unknown;
                    info.Description = "Unknown Kerio UDP type 0x" + datagram[2].ToString("X2") + ".";
                    break;
            }

            return info;
        }

        private static void InspectData(byte[] datagram, byte[] sessionKey, KerioUdpDatagramInfo info)
        {
            info.DecryptionAttempted = false;

            if (datagram.Length < DataOuterHeaderLength + GcmWireOverhead)
            {
                info.DecryptionError = "DATA datagram is shorter than the 4-byte outer header + 12-byte IV + 16-byte tag.";
                return;
            }

            info.CipherSlot = datagram[3];
            info.GcmIvLength = GcmIvLength;
            info.GcmTagLength = GcmTagLength;
            info.CiphertextLength = datagram.Length - DataOuterHeaderLength - GcmWireOverhead;

            if (sessionKey == null || sessionKey.Length != 16)
            {
                info.DecryptionError = "No valid 16-byte negotiated AES key is available.";
                return;
            }

            byte[] iv = new byte[GcmIvLength];
            byte[] tag = new byte[GcmTagLength];
            byte[] ciphertext = new byte[info.CiphertextLength];
            byte[] plaintext = null;

            Buffer.BlockCopy(datagram, DataOuterHeaderLength, iv, 0, iv.Length);
            Buffer.BlockCopy(datagram, DataOuterHeaderLength + iv.Length, tag, 0, tag.Length);
            if (ciphertext.Length > 0)
                Buffer.BlockCopy(datagram, DataOuterHeaderLength + GcmWireOverhead, ciphertext, 0, ciphertext.Length);

            try
            {
                info.DecryptionAttempted = true;
                int status;
                if (!KerioAesGcmCng.TryDecrypt(sessionKey, iv, tag, ciphertext, out plaintext, out status))
                {
                    info.DecryptionSucceeded = false;
                    info.CngStatusHex = KerioAesGcmCng.FormatStatus(status);
                    info.DecryptionError = "AES-GCM authentication/decryption failed.";
                    return;
                }

                info.DecryptionSucceeded = true;
                info.CngStatusHex = KerioAesGcmCng.FormatStatus(0);
                info.PlaintextLength = plaintext.Length;
                AnalyzePlaintext(plaintext, info);
            }
            finally
            {
                Array.Clear(iv, 0, iv.Length);
                Array.Clear(tag, 0, tag.Length);
                Array.Clear(ciphertext, 0, ciphertext.Length);
                if (plaintext != null)
                    Array.Clear(plaintext, 0, plaintext.Length);
            }
        }

        private static void AnalyzePlaintext(byte[] plaintext, KerioUdpDatagramInfo info)
        {
            if (plaintext == null || plaintext.Length < 2)
            {
                info.PlaintextMode = "too short to classify";
                return;
            }

            int logicalFrameLength = plaintext.Length;

            // Kerio protocol v4 path observed in 9.6.1 appends a 32-bit
            // big-endian packet counter and, in one Ethernet path, a 16-bit
            // one's-complement checksum. Detect the checksum form first.
            if (plaintext.Length >= 8)
            {
                ushort receivedChecksum = ReadUInt16LittleEndian(plaintext, plaintext.Length - 2);
                ushort calculatedChecksum = ComputeKerioChecksum(plaintext, 0, plaintext.Length - 2);
                info.ChecksumCalculatedHex = calculatedChecksum.ToString("X4");
                info.ChecksumReceivedHex = receivedChecksum.ToString("X4");

                if (receivedChecksum == calculatedChecksum)
                {
                    info.ChecksumPresent = true;
                    info.ChecksumValid = true;
                    int packetIdOffset = plaintext.Length - 6;
                    info.PacketId = ReadUInt32BigEndian(plaintext, packetIdOffset);
                    logicalFrameLength = packetIdOffset;
                    info.PlaintextMode = "protocol-v4 sequence + checksum";
                }
            }

            // A second 9.6.1 path appends the packet counter without the
            // checksum. Keep this as a candidate only; the diagnostic does not assert
            // it unless the decrypted frame metadata also looks plausible.
            if (!info.ChecksumPresent && plaintext.Length >= 6)
            {
                int packetIdOffset = plaintext.Length - 4;
                info.PacketId = ReadUInt32BigEndian(plaintext, packetIdOffset);
                logicalFrameLength = packetIdOffset;
                info.PlaintextMode = "candidate protocol-v4 sequence-only";
            }

            info.LogicalFrameLength = logicalFrameLength;
            if (logicalFrameLength < 2)
                return;

            ushort etherType = ReadUInt16BigEndian(plaintext, 0);
            info.EtherType = etherType;
            info.EtherTypeName = GetEtherTypeName(etherType);

            if (etherType == 0x0800)
                ParseIpv4Metadata(plaintext, 2, logicalFrameLength - 2, info);
            else if (etherType == 0x86DD)
                ParseIpv6Metadata(plaintext, 2, logicalFrameLength - 2, info);
        }

        /// <summary>
        /// Kerio calls its generic Internet-checksum routine over the bytes and
        /// writes the returned 16-bit value in host order. On little-endian
        /// Windows/x86 this is equivalent to summing little-endian 16-bit words
        /// and comparing the native UInt16 stored in the packet.
        /// </summary>
        public static ushort ComputeKerioChecksum(byte[] data, int offset, int count)
        {
            if (data == null)
                throw new ArgumentNullException("data");
            if (offset < 0 || count < 0 || offset + count > data.Length)
                throw new ArgumentOutOfRangeException("count");

            uint sum = 0;
            int i = 0;
            while (i + 1 < count)
            {
                sum += (uint)(data[offset + i] | (data[offset + i + 1] << 8));
                i += 2;
            }

            if (i < count)
                sum += data[offset + i];

            while ((sum >> 16) != 0)
                sum = (sum & 0xFFFFU) + (sum >> 16);

            return (ushort)(~sum & 0xFFFFU);
        }

        private static void ParseIpv4Metadata(byte[] bytes, int offset, int available, KerioUdpDatagramInfo info)
        {
            if (available < 20 || offset < 0 || offset + available > bytes.Length)
                return;

            byte versionAndHeader = bytes[offset];
            int version = versionAndHeader >> 4;
            int headerLength = (versionAndHeader & 0x0F) * 4;
            if (version != 4 || headerLength < 20 || headerLength > available)
                return;

            int totalLength = ReadUInt16BigEndian(bytes, offset + 2);
            if (totalLength < headerLength || totalLength > available)
                return;

            info.NetworkLayer = "IPv4";
            info.IpProtocol = bytes[offset + 9];
            info.IpTotalLength = totalLength;
            info.SourceIp = ReadIpv4(bytes, offset + 12);
            info.DestinationIp = ReadIpv4(bytes, offset + 16);

            if (info.IpProtocol == 1 && totalLength >= headerLength + 8)
            {
                int icmpOffset = offset + headerLength;
                info.IcmpType = bytes[icmpOffset];
                info.IcmpCode = bytes[icmpOffset + 1];
                info.IcmpIdentifier = ReadUInt16BigEndian(bytes, icmpOffset + 4);
                info.IcmpSequence = ReadUInt16BigEndian(bytes, icmpOffset + 6);
            }
        }

        private static void ParseIpv6Metadata(byte[] bytes, int offset, int available, KerioUdpDatagramInfo info)
        {
            if (available < 40 || offset < 0 || offset + available > bytes.Length)
                return;
            if ((bytes[offset] >> 4) != 6)
                return;

            int payloadLength = ReadUInt16BigEndian(bytes, offset + 4);
            int totalLength = payloadLength + 40;
            if (totalLength > available)
                return;

            byte[] source = new byte[16];
            byte[] destination = new byte[16];
            Buffer.BlockCopy(bytes, offset + 8, source, 0, 16);
            Buffer.BlockCopy(bytes, offset + 24, destination, 0, 16);

            info.NetworkLayer = "IPv6";
            info.IpProtocol = bytes[offset + 6];
            info.IpTotalLength = totalLength;
            info.SourceIp = new IPAddress(source).ToString();
            info.DestinationIp = new IPAddress(destination).ToString();
        }

        private static string ReadIpv4(byte[] bytes, int offset)
        {
            byte[] address = new byte[4];
            Buffer.BlockCopy(bytes, offset, address, 0, 4);
            return new IPAddress(address).ToString();
        }

        private static ushort ReadUInt16BigEndian(byte[] bytes, int offset)
        {
            return (ushort)((bytes[offset] << 8) | bytes[offset + 1]);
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

        private static string GetEtherTypeName(ushort etherType)
        {
            switch (etherType)
            {
                case 0x0800: return "IPv4";
                case 0x0806: return "ARP";
                case 0x86DD: return "IPv6";
                case 0x8100: return "802.1Q VLAN";
                default: return "0x" + etherType.ToString("X4");
            }
        }
    }

    public enum KerioUdpDatagramKind
    {
        Unknown = 0,
        Data = 1,
        Connect = 2,
        KeepAlive = 3
    }

    public sealed class KerioUdpDatagramInfo
    {
        public int DatagramLength { get; set; }
        public string SafeHeaderHex { get; set; }
        public KerioUdpDatagramKind Kind { get; set; }
        public string Description { get; set; }
        public byte? CipherSlot { get; set; }
        public int GcmIvLength { get; set; }
        public int GcmTagLength { get; set; }
        public int CiphertextLength { get; set; }
        public bool DecryptionAttempted { get; set; }
        public bool DecryptionSucceeded { get; set; }
        public string CngStatusHex { get; set; }
        public string DecryptionError { get; set; }
        public int PlaintextLength { get; set; }
        public string PlaintextMode { get; set; }
        public bool ChecksumPresent { get; set; }
        public bool ChecksumValid { get; set; }
        public string ChecksumCalculatedHex { get; set; }
        public string ChecksumReceivedHex { get; set; }
        public uint? PacketId { get; set; }
        public int LogicalFrameLength { get; set; }
        public ushort? EtherType { get; set; }
        public string EtherTypeName { get; set; }
        public string NetworkLayer { get; set; }
        public byte? IpProtocol { get; set; }
        public int? IpTotalLength { get; set; }
        public string SourceIp { get; set; }
        public string DestinationIp { get; set; }
        public byte? IcmpType { get; set; }
        public byte? IcmpCode { get; set; }
        public ushort? IcmpIdentifier { get; set; }
        public ushort? IcmpSequence { get; set; }
    }
}
