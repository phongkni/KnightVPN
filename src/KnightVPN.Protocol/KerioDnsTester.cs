using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace KnightVPN.Protocol
{
    public sealed class KerioDnsQueryResult
    {
        public bool Attempted { get; set; }
        public bool Succeeded { get; set; }
        public string Server { get; set; }
        public string QueryName { get; set; }
        public int ResponseCode { get; set; }
        public int AnswerCount { get; set; }
        public long RoundTripMilliseconds { get; set; }
        public List<string> ARecords { get; private set; }
        public string Error { get; set; }

        public KerioDnsQueryResult()
        {
            ARecords = new List<string>();
        }
    }

    public sealed class KerioSystemDnsResult
    {
        public bool Attempted { get; set; }
        public bool Succeeded { get; set; }
        public string QueryName { get; set; }
        public long ElapsedMilliseconds { get; set; }
        public List<string> Addresses { get; private set; }
        public string Error { get; set; }

        public KerioSystemDnsResult()
        {
            Addresses = new List<string>();
        }
    }

    /// <summary>
    /// Small DNS diagnostics used only when the user supplies an optional
    /// test hostname. The direct query proves UDP/53 reaches the Kerio DNS
    /// server through Wintun; the system query proves Windows DNS selection
    /// can resolve the same name using the temporary interface configuration.
    /// </summary>
    public static class KerioDnsTester
    {
        public static KerioDnsQueryResult QueryA(string serverIpv4, string queryName, int timeoutMilliseconds)
        {
            KerioDnsQueryResult result = new KerioDnsQueryResult();
            result.Attempted = true;
            result.Server = serverIpv4;
            result.QueryName = NormalizeQueryName(queryName);
            if (string.IsNullOrWhiteSpace(result.QueryName))
            {
                result.Error = "DNS test name is empty or invalid.";
                return result;
            }

            IPAddress server;
            if (!IPAddress.TryParse(serverIpv4, out server) || server.AddressFamily != AddressFamily.InterNetwork)
            {
                result.Error = "DNS server is not a valid IPv4 address.";
                return result;
            }

            ushort id = (ushort)(Environment.TickCount & 0xFFFF);
            byte[] query = BuildQuery(id, result.QueryName);
            try
            {
                using (UdpClient udp = new UdpClient(AddressFamily.InterNetwork))
                {
                    udp.Client.ReceiveTimeout = Math.Max(500, timeoutMilliseconds);
                    udp.Connect(new IPEndPoint(server, 53));
                    Stopwatch sw = Stopwatch.StartNew();
                    udp.Send(query, query.Length);
                    IPEndPoint remote = null;
                    byte[] response = udp.Receive(ref remote);
                    sw.Stop();
                    result.RoundTripMilliseconds = sw.ElapsedMilliseconds;
                    ParseResponse(response, id, result);
                }
            }
            catch (SocketException ex)
            {
                result.Error = "UDP DNS query failed: " + ex.SocketErrorCode + " - " + ex.Message;
            }
            catch (Exception ex)
            {
                result.Error = ex.GetType().Name + ": " + ex.Message;
            }
            finally
            {
                Array.Clear(query, 0, query.Length);
            }
            return result;
        }

        public static KerioSystemDnsResult ResolveWithWindows(string queryName, int timeoutMilliseconds)
        {
            KerioSystemDnsResult result = new KerioSystemDnsResult();
            result.Attempted = true;
            result.QueryName = NormalizeQueryName(queryName);
            if (string.IsNullOrWhiteSpace(result.QueryName))
            {
                result.Error = "DNS test name is empty or invalid.";
                return result;
            }

            IAsyncResult pending = null;
            Stopwatch sw = Stopwatch.StartNew();
            try
            {
                pending = Dns.BeginGetHostAddresses(result.QueryName, null, null);
                int timeout = Math.Max(500, timeoutMilliseconds);
                if (!pending.AsyncWaitHandle.WaitOne(timeout))
                {
                    sw.Stop();
                    result.ElapsedMilliseconds = sw.ElapsedMilliseconds;
                    result.Error = "Windows DNS resolver timed out after " + timeout + " ms.";
                    return result;
                }

                IPAddress[] addresses = Dns.EndGetHostAddresses(pending);
                sw.Stop();
                result.ElapsedMilliseconds = sw.ElapsedMilliseconds;
                for (int i = 0; i < addresses.Length; i++)
                {
                    if (addresses[i].AddressFamily == AddressFamily.InterNetwork)
                        result.Addresses.Add(addresses[i].ToString());
                }
                result.Succeeded = result.Addresses.Count > 0;
                if (!result.Succeeded)
                    result.Error = "Windows resolver returned no IPv4 address.";
            }
            catch (Exception ex)
            {
                sw.Stop();
                result.ElapsedMilliseconds = sw.ElapsedMilliseconds;
                result.Error = ex.GetType().Name + ": " + ex.Message;
            }
            finally
            {
                if (pending != null && pending.AsyncWaitHandle != null)
                    pending.AsyncWaitHandle.Close();
            }
            return result;
        }

        public static string ExpandWithSuffix(string name, string suffix)
        {
            string normalized = NormalizeQueryName(name);
            if (string.IsNullOrWhiteSpace(normalized))
                return string.Empty;
            if (normalized.IndexOf('.') >= 0 || string.IsNullOrWhiteSpace(suffix))
                return normalized;
            return normalized + "." + suffix.Trim().Trim('.');
        }

        private static byte[] BuildQuery(ushort id, string name)
        {
            List<byte> bytes = new List<byte>();
            bytes.Add((byte)(id >> 8));
            bytes.Add((byte)id);
            bytes.Add(0x01); bytes.Add(0x00); // recursion desired
            bytes.Add(0x00); bytes.Add(0x01); // QDCOUNT
            bytes.Add(0x00); bytes.Add(0x00); // ANCOUNT
            bytes.Add(0x00); bytes.Add(0x00); // NSCOUNT
            bytes.Add(0x00); bytes.Add(0x00); // ARCOUNT

            string[] labels = name.Split('.');
            for (int i = 0; i < labels.Length; i++)
            {
                byte[] label = Encoding.ASCII.GetBytes(labels[i]);
                bytes.Add((byte)label.Length);
                bytes.AddRange(label);
            }
            bytes.Add(0x00);
            bytes.Add(0x00); bytes.Add(0x01); // QTYPE A
            bytes.Add(0x00); bytes.Add(0x01); // QCLASS IN
            return bytes.ToArray();
        }

        private static void ParseResponse(byte[] response, ushort expectedId, KerioDnsQueryResult result)
        {
            if (response == null || response.Length < 12)
            {
                result.Error = "DNS response is too short.";
                return;
            }

            ushort id = ReadUInt16(response, 0);
            if (id != expectedId)
            {
                result.Error = "DNS transaction ID mismatch.";
                return;
            }

            ushort flags = ReadUInt16(response, 2);
            result.ResponseCode = flags & 0x000F;
            int qd = ReadUInt16(response, 4);
            int an = ReadUInt16(response, 6);
            result.AnswerCount = an;
            int offset = 12;

            for (int q = 0; q < qd; q++)
            {
                if (!SkipName(response, ref offset) || offset + 4 > response.Length)
                {
                    result.Error = "Malformed DNS question section.";
                    return;
                }
                offset += 4;
            }

            for (int a = 0; a < an; a++)
            {
                if (!SkipName(response, ref offset) || offset + 10 > response.Length)
                {
                    result.Error = "Malformed DNS answer section.";
                    return;
                }
                ushort type = ReadUInt16(response, offset); offset += 2;
                ushort cls = ReadUInt16(response, offset); offset += 2;
                offset += 4; // TTL
                ushort rdLength = ReadUInt16(response, offset); offset += 2;
                if (offset + rdLength > response.Length)
                {
                    result.Error = "Malformed DNS RDATA length.";
                    return;
                }

                if (type == 1 && cls == 1 && rdLength == 4)
                {
                    result.ARecords.Add(new IPAddress(new byte[]
                    {
                        response[offset], response[offset + 1], response[offset + 2], response[offset + 3]
                    }).ToString());
                }
                offset += rdLength;
            }

            result.Succeeded = result.ResponseCode == 0;
            if (!result.Succeeded)
                result.Error = "DNS server returned RCODE " + result.ResponseCode.ToString(CultureInfo.InvariantCulture) + ".";
        }

        private static bool SkipName(byte[] data, ref int offset)
        {
            int guard = 0;
            while (offset < data.Length && guard++ < 128)
            {
                byte length = data[offset++];
                if (length == 0)
                    return true;
                if ((length & 0xC0) == 0xC0)
                {
                    if (offset >= data.Length)
                        return false;
                    offset++;
                    return true;
                }
                if ((length & 0xC0) != 0 || offset + length > data.Length)
                    return false;
                offset += length;
            }
            return false;
        }

        private static ushort ReadUInt16(byte[] data, int offset)
        {
            return (ushort)((data[offset] << 8) | data[offset + 1]);
        }

        private static string NormalizeQueryName(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;
            string name = value.Trim().Trim('.');
            if (name.Length == 0 || name.Length > 253)
                return string.Empty;
            string[] labels = name.Split('.');
            for (int i = 0; i < labels.Length; i++)
            {
                string label = labels[i];
                if (label.Length == 0 || label.Length > 63)
                    return string.Empty;
                for (int c = 0; c < label.Length; c++)
                {
                    char ch = label[c];
                    if (!(char.IsLetterOrDigit(ch) || ch == '-' || ch == '_'))
                        return string.Empty;
                }
            }
            return name;
        }
    }
}
