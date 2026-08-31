using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;

namespace KnightVPN.Protocol
{
    public enum KnightVpnServiceCommand
    {
        Ping = 0,
        Connect = 1,
        Disconnect = 2,
        GetStatus = 3,
        GetLog = 4,
        ClearLog = 5
    }

    [DataContract]
    public sealed class KnightVpnServiceServerTarget
    {
        [DataMember(Order = 1)] public string Host { get; set; }
        [DataMember(Order = 2)] public string Fingerprint { get; set; }
    }

    [DataContract]
    public sealed class KnightVpnServiceConnectionOptions
    {
        public KnightVpnServiceConnectionOptions()
        {
            Servers = new List<KnightVpnServiceServerTarget>();
        }

        [DataMember(Order = 1)] public string ProfileName { get; set; }
        [DataMember(Order = 2)] public List<KnightVpnServiceServerTarget> Servers { get; set; }
        [DataMember(Order = 3)] public int Port { get; set; }
        [DataMember(Order = 4)] public string Username { get; set; }
        [DataMember(Order = 5)] public string Password { get; set; }
        [DataMember(Order = 6)] public string HealthTarget { get; set; }
        [DataMember(Order = 7)] public string DnsTestName { get; set; }
        [DataMember(Order = 8)] public bool AutoReconnect { get; set; }
        [DataMember(Order = 9)] public bool AutomaticRekey { get; set; }
    }

    [DataContract]
    public sealed class KnightVpnServiceStatus
    {
        [DataMember(Order = 1)] public string ServiceVersion { get; set; }
        [DataMember(Order = 2)] public string State { get; set; }
        [DataMember(Order = 3)] public string Message { get; set; }
        [DataMember(Order = 4)] public bool EngineRunning { get; set; }
        [DataMember(Order = 5)] public bool Connected { get; set; }
        [DataMember(Order = 6)] public string ProfileName { get; set; }
        [DataMember(Order = 7)] public string ActiveServer { get; set; }
        [DataMember(Order = 8)] public int ActiveServerIndex { get; set; }
        [DataMember(Order = 9)] public int ServerCount { get; set; }
        [DataMember(Order = 10)] public string AssignedVpnIp { get; set; }
        [DataMember(Order = 11)] public string VpnSubnet { get; set; }
        [DataMember(Order = 12)] public long ConnectedSeconds { get; set; }
        [DataMember(Order = 13)] public int TxPackets { get; set; }
        [DataMember(Order = 14)] public int RxPackets { get; set; }
        [DataMember(Order = 15)] public int RoutesApplied { get; set; }
        [DataMember(Order = 16)] public bool DnsConfigured { get; set; }
        [DataMember(Order = 17)] public byte ActiveCipherSlot { get; set; }
        [DataMember(Order = 18)] public int RekeyCompleted { get; set; }
        [DataMember(Order = 19)] public int RekeyTriggered { get; set; }
        [DataMember(Order = 20)] public int TlsKeepAliveSent { get; set; }
        [DataMember(Order = 21)] public int TlsKeepAliveReceived { get; set; }
        [DataMember(Order = 22)] public string LastTermination { get; set; }
        [DataMember(Order = 23)] public string LastResultStatus { get; set; }
        [DataMember(Order = 24)] public bool AutoReconnect { get; set; }
        [DataMember(Order = 25)] public bool AutomaticRekey { get; set; }
        [DataMember(Order = 26)] public DateTime UpdatedUtc { get; set; }
        [DataMember(Order = 27)] public string OwnerSid { get; set; }
    }

    [DataContract]
    public sealed class KnightVpnServiceRequest
    {
        [DataMember(Order = 1)] public KnightVpnServiceCommand Command { get; set; }
        [DataMember(Order = 2)] public KnightVpnServiceConnectionOptions Connection { get; set; }
        [DataMember(Order = 3)] public int LogOffset { get; set; }
    }

    [DataContract]
    public sealed class KnightVpnServiceResponse
    {
        [DataMember(Order = 1)] public bool Succeeded { get; set; }
        [DataMember(Order = 2)] public string Error { get; set; }
        [DataMember(Order = 3)] public KnightVpnServiceStatus Status { get; set; }
        [DataMember(Order = 4)] public string LogText { get; set; }
        [DataMember(Order = 5)] public int NextLogOffset { get; set; }
    }

    public static class KnightVpnServiceProtocol
    {
        public const string PipeName = "KnightVPN.Service.v1";
        public const string ServiceName = "KnightVPNService";
        public const int MaxFrameBytes = 4 * 1024 * 1024;

        public static void WriteRequest(Stream stream, KnightVpnServiceRequest request)
        {
            WriteObject(stream, request, typeof(KnightVpnServiceRequest));
        }

        public static KnightVpnServiceRequest ReadRequest(Stream stream)
        {
            return (KnightVpnServiceRequest)ReadObject(stream, typeof(KnightVpnServiceRequest));
        }

        public static void WriteResponse(Stream stream, KnightVpnServiceResponse response)
        {
            WriteObject(stream, response, typeof(KnightVpnServiceResponse));
        }

        public static KnightVpnServiceResponse ReadResponse(Stream stream)
        {
            return (KnightVpnServiceResponse)ReadObject(stream, typeof(KnightVpnServiceResponse));
        }

        private static void WriteObject(Stream stream, object value, Type type)
        {
            if (stream == null) throw new ArgumentNullException("stream");
            if (value == null) throw new ArgumentNullException("value");

            byte[] payload;
            DataContractJsonSerializer serializer = new DataContractJsonSerializer(type);
            using (MemoryStream memory = new MemoryStream())
            {
                serializer.WriteObject(memory, value);
                payload = memory.ToArray();
            }

            if (payload.Length <= 0 || payload.Length > MaxFrameBytes)
                throw new InvalidDataException("KnightVPN service IPC frame size is invalid.");

            byte[] length = BitConverter.GetBytes(payload.Length);
            try
            {
                stream.Write(length, 0, length.Length);
                stream.Write(payload, 0, payload.Length);
                stream.Flush();
            }
            finally
            {
                Array.Clear(payload, 0, payload.Length);
                Array.Clear(length, 0, length.Length);
            }
        }

        private static object ReadObject(Stream stream, Type type)
        {
            if (stream == null) throw new ArgumentNullException("stream");

            byte[] lengthBytes = ReadExact(stream, 4);
            int length = BitConverter.ToInt32(lengthBytes, 0);
            if (length <= 0 || length > MaxFrameBytes)
                throw new InvalidDataException("KnightVPN service IPC frame size is invalid: " + length.ToString());

            byte[] payload = ReadExact(stream, length);
            try
            {
                DataContractJsonSerializer serializer = new DataContractJsonSerializer(type);
                using (MemoryStream memory = new MemoryStream(payload, false))
                    return serializer.ReadObject(memory);
            }
            finally
            {
                Array.Clear(payload, 0, payload.Length);
            }
        }

        private static byte[] ReadExact(Stream stream, int count)
        {
            byte[] buffer = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int read = stream.Read(buffer, offset, count - offset);
                if (read <= 0)
                    throw new EndOfStreamException("KnightVPN service IPC stream closed unexpectedly.");
                offset += read;
            }
            return buffer;
        }
    }
}
