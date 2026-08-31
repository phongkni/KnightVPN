using System;
using System.Security.Cryptography.X509Certificates;

namespace KnightVPN.Protocol
{
    public static class KerioProbe
    {
        public static KerioProbeResult Run(
            string host,
            int port,
            string fingerprint,
            bool acceptAnyCertificate,
            int timeoutMilliseconds)
        {
            using (KerioTlsConnection connection = KerioTlsConnection.Connect(
                host,
                port,
                fingerprint,
                acceptAnyCertificate,
                timeoutMilliseconds))
            {
                X509Certificate2 certificate = connection.RemoteCertificate;
                CertificateFingerprints fingerprints = certificate == null
                    ? new CertificateFingerprints(string.Empty, string.Empty)
                    : KerioTlsConnection.GetFingerprints(certificate);

                byte[] rawVersion = KerioProtocol.SerializeVersion();
                connection.SendVersion(KerioProtocol.ClientProtocolVersion);
                KerioProtocol.Frame response = connection.Receive();

                bool expected = response.Type == (byte)KerioProtocol.MessageType.Version
                    && response.Payload != null
                    && response.Payload.Length == 1;

                return new KerioProbeResult
                {
                    Host = host,
                    Port = port,
                    CertificateSubject = certificate == null ? string.Empty : certificate.Subject,
                    CertificateMd5 = fingerprints.Md5,
                    CertificateSha256 = fingerprints.Sha256,
                    TxHex = KerioProtocol.ToHex(rawVersion),
                    RxType = response.Type,
                    RxHex = KerioProtocol.ToHex(response.Payload),
                    IsVersionResponse = expected,
                    ServerProtocolVersion = expected ? (int?)response.Payload[0] : null
                };
            }
        }
    }

    public sealed class KerioProbeResult
    {
        public string Host { get; set; }
        public int Port { get; set; }
        public string CertificateSubject { get; set; }
        public string CertificateMd5 { get; set; }
        public string CertificateSha256 { get; set; }
        public string TxHex { get; set; }
        public byte RxType { get; set; }
        public string RxHex { get; set; }
        public bool IsVersionResponse { get; set; }
        public int? ServerProtocolVersion { get; set; }
    }
}
