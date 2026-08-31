using System;
using System.Text;

namespace KnightVPN.Protocol
{
    public static class KerioProtocol
    {
        public const byte Magic = 0x4B;
        public const int HeaderLength = 4;
        public const int MaxObservedFrameLength = 0xFA00;
        public const byte ClientProtocolVersion = 4;

        // Message IDs confirmed from Kerio Control VPN Client 9.6.1.
        public enum MessageType : byte
        {
            Username = 0x01,
            Password = 0x02,
            Ok = 0x03,
            Error = 0x04,
            QueryIpConfig = 0x05,
            ReplyIpConfig = 0x06,
            SecretReceived = 0x07,
            QueryKeyChange = 0x08,
            ReplyKeyChange = 0x09,
            QueryKeepAlive = 0x0A,
            ReplyKeepAlive = 0x0B,
            Routes = 0x13,
            Version = 0x16
        }

        public struct Frame
        {
            public Frame(byte type, byte[] payload)
            {
                Type = type;
                Payload = payload ?? new byte[0];
            }

            public byte Type { get; private set; }
            public byte[] Payload { get; private set; }

            public int TotalLength
            {
                get { return HeaderLength + Payload.Length; }
            }
        }

        public static byte[] Serialize(byte type, byte[] payload)
        {
            if (payload == null)
                payload = new byte[0];

            int totalLength = HeaderLength + payload.Length;
            if (totalLength > ushort.MaxValue || totalLength > MaxObservedFrameLength)
                throw new ArgumentOutOfRangeException("payload", "Kerio control frame is too large.");

            byte[] frame = new byte[totalLength];
            frame[0] = Magic;
            frame[1] = (byte)(totalLength & 0xFF);
            frame[2] = (byte)((totalLength >> 8) & 0xFF);
            frame[3] = type;

            if (payload.Length > 0)
                Buffer.BlockCopy(payload, 0, frame, HeaderLength, payload.Length);

            return frame;
        }

        public static byte[] SerializeVersion()
        {
            return SerializeVersion(ClientProtocolVersion);
        }

        public static byte[] SerializeVersion(byte version)
        {
            return Serialize((byte)MessageType.Version, new byte[] { version });
        }

        public static byte[] EncodeNullTerminatedUtf8(string value)
        {
            if (value == null)
                value = string.Empty;
            if (value.IndexOf('\0') >= 0)
                throw new ArgumentException("Kerio text fields cannot contain a NUL character.", "value");

            byte[] text = Encoding.UTF8.GetBytes(value);
            if (text.Length + 1 > MaxObservedFrameLength - HeaderLength)
                throw new ArgumentOutOfRangeException("value", "Kerio text field is too large.");

            byte[] payload = new byte[text.Length + 1];
            if (text.Length > 0)
                Buffer.BlockCopy(text, 0, payload, 0, text.Length);
            payload[payload.Length - 1] = 0;
            return payload;
        }

        public static string ToHex(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0)
                return string.Empty;

            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++)
                sb.Append(bytes[i].ToString("x2"));
            return sb.ToString();
        }

        public static string ToHexPreview(byte[] bytes, int maxBytes)
        {
            if (bytes == null || bytes.Length == 0)
                return "<empty>";
            if (maxBytes < 1)
                maxBytes = 1;

            int count = Math.Min(bytes.Length, maxBytes);
            StringBuilder sb = new StringBuilder(count * 2 + 32);
            for (int i = 0; i < count; i++)
                sb.Append(bytes[i].ToString("x2"));
            if (bytes.Length > count)
                sb.Append("...(+").Append(bytes.Length - count).Append(" bytes)");
            return sb.ToString();
        }

        public static string GetMessageTypeName(byte type)
        {
            switch (type)
            {
                case (byte)MessageType.Username: return "USERNAME";
                case (byte)MessageType.Password: return "PASSWORD";
                case (byte)MessageType.Ok: return "OK";
                case (byte)MessageType.Error: return "ERR";
                case (byte)MessageType.QueryIpConfig: return "Q_IPCONFIG";
                case (byte)MessageType.ReplyIpConfig: return "R_IPCONFIG";
                case (byte)MessageType.SecretReceived: return "SECRET_RECEIVED";
                case (byte)MessageType.QueryKeyChange: return "Q_KEYCHANGE";
                case (byte)MessageType.ReplyKeyChange: return "R_KEYCHANGE";
                case (byte)MessageType.QueryKeepAlive: return "Q_KEEPALIVE";
                case (byte)MessageType.ReplyKeepAlive: return "R_KEEPALIVE";
                case (byte)MessageType.Routes: return "ROUTES";
                case (byte)MessageType.Version: return "VERSION";
                default: return "UNKNOWN_0x" + type.ToString("X2");
            }
        }
    }
}
