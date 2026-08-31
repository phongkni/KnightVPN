using System;
using System.Security.Cryptography.X509Certificates;

namespace KnightVPN.Protocol
{
    public static class KerioAuthentication
    {
        public static KerioAuthenticationResult TestLogin(
            string host,
            int port,
            string username,
            string password,
            string fingerprint,
            bool acceptAnyCertificate,
            int timeoutMilliseconds)
        {
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentException("Username is required.", "username");
            if (password == null)
                throw new ArgumentNullException("password");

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

                KerioAuthenticationResult result = new KerioAuthenticationResult();
                result.Host = host;
                result.Port = port;
                result.CertificateSubject = certificate == null ? string.Empty : certificate.Subject;
                result.CertificateMd5 = fingerprints.Md5;
                result.CertificateSha256 = fingerprints.Sha256;
                result.Username = username;

                // 1) Negotiate protocol version.
                connection.SendVersion(KerioProtocol.ClientProtocolVersion);
                KerioProtocol.Frame versionResponse = connection.Receive();
                result.VersionResponseType = versionResponse.Type;
                result.VersionResponsePayloadHex = KerioProtocol.ToHex(versionResponse.Payload);

                if (versionResponse.Type != (byte)KerioProtocol.MessageType.Version ||
                    versionResponse.Payload == null ||
                    versionResponse.Payload.Length != 1)
                {
                    result.Stage = KerioAuthenticationStage.Version;
                    result.Status = KerioAuthenticationStatus.UnexpectedResponse;
                    result.Message = string.Format(
                        "Unexpected VERSION response: type=0x{0:X2}, payload={1}.",
                        versionResponse.Type,
                        result.VersionResponsePayloadHex);
                    return result;
                }

                result.ServerProtocolVersion = versionResponse.Payload[0];
                if (result.ServerProtocolVersion.Value != KerioProtocol.ClientProtocolVersion)
                {
                    result.Stage = KerioAuthenticationStage.Version;
                    result.Status = KerioAuthenticationStatus.ProtocolVersionMismatch;
                    result.Message = string.Format(
                        "Server protocol version is {0}; this Phase 1 client currently requires version {1}.",
                        result.ServerProtocolVersion.Value,
                        KerioProtocol.ClientProtocolVersion);
                    return result;
                }

                // 2) Send USERNAME as a NUL-terminated UTF-8 string.
                connection.Send(
                    (byte)KerioProtocol.MessageType.Username,
                    KerioProtocol.EncodeNullTerminatedUtf8(username));

                KerioProtocol.Frame usernameResponse = connection.Receive();
                result.UsernameResponseType = usernameResponse.Type;
                result.UsernameResponsePayloadHex = KerioProtocol.ToHex(usernameResponse.Payload);

                if (usernameResponse.Type == (byte)KerioProtocol.MessageType.Error)
                {
                    result.Stage = KerioAuthenticationStage.Username;
                    result.Status = KerioAuthenticationStatus.Rejected;
                    result.ErrorCode = GetFirstByte(usernameResponse.Payload);
                    result.Message = "Kerio server rejected the USERNAME stage.";
                    return result;
                }

                if (usernameResponse.Type != (byte)KerioProtocol.MessageType.Ok)
                {
                    result.Stage = KerioAuthenticationStage.Username;
                    result.Status = KerioAuthenticationStatus.UnexpectedResponse;
                    result.Message = string.Format(
                        "Unexpected USERNAME response: type=0x{0:X2}, payload={1}.",
                        usernameResponse.Type,
                        result.UsernameResponsePayloadHex);
                    return result;
                }

                // 3) Send PASSWORD. The password is never copied into the result or log.
                connection.Send(
                    (byte)KerioProtocol.MessageType.Password,
                    KerioProtocol.EncodeNullTerminatedUtf8(password));

                KerioProtocol.Frame passwordResponse = connection.Receive();
                result.PasswordResponseType = passwordResponse.Type;
                result.PasswordResponsePayloadHex = KerioProtocol.ToHex(passwordResponse.Payload);
                result.Stage = KerioAuthenticationStage.Password;

                if (passwordResponse.Type == (byte)KerioProtocol.MessageType.Ok)
                {
                    result.Status = KerioAuthenticationStatus.Success;
                    result.Message = "Kerio :4090 authentication succeeded.";
                    return result;
                }

                if (passwordResponse.Type == (byte)KerioProtocol.MessageType.Error)
                {
                    result.Status = KerioAuthenticationStatus.AuthenticationFailed;
                    result.ErrorCode = GetFirstByte(passwordResponse.Payload);
                    result.Message = "Authentication failed.";
                    return result;
                }

                result.Status = KerioAuthenticationStatus.UnexpectedResponse;
                result.Message = string.Format(
                    "Unexpected PASSWORD response: type=0x{0:X2}, payload={1}.",
                    passwordResponse.Type,
                    result.PasswordResponsePayloadHex);
                return result;
            }
        }

        private static int? GetFirstByte(byte[] payload)
        {
            if (payload == null || payload.Length == 0)
                return null;
            return payload[0];
        }
    }

    public enum KerioAuthenticationStage
    {
        None = 0,
        Version = 1,
        Username = 2,
        Password = 3
    }

    public enum KerioAuthenticationStatus
    {
        Unknown = 0,
        Success = 1,
        AuthenticationFailed = 2,
        Rejected = 3,
        UnexpectedResponse = 4,
        ProtocolVersionMismatch = 5
    }

    public sealed class KerioAuthenticationResult
    {
        public string Host { get; set; }
        public int Port { get; set; }
        public string Username { get; set; }
        public string CertificateSubject { get; set; }
        public string CertificateMd5 { get; set; }
        public string CertificateSha256 { get; set; }

        public byte VersionResponseType { get; set; }
        public string VersionResponsePayloadHex { get; set; }
        public int? ServerProtocolVersion { get; set; }

        public byte UsernameResponseType { get; set; }
        public string UsernameResponsePayloadHex { get; set; }

        public byte PasswordResponseType { get; set; }
        public string PasswordResponsePayloadHex { get; set; }

        public int? ErrorCode { get; set; }
        public KerioAuthenticationStage Stage { get; set; }
        public KerioAuthenticationStatus Status { get; set; }
        public string Message { get; set; }

        public bool IsSuccess
        {
            get { return Status == KerioAuthenticationStatus.Success; }
        }
    }
}
