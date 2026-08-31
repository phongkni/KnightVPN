using System;
using System.Security.Cryptography;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Builds the protocol-v4 Q_KEYCHANGE payload recovered from the official
    /// Kerio VPN Client 9.6.1. Layout:
    ///   byte 0   : number of cipher configurations (1)
    ///   byte 1   : new cipher slot
    ///   byte 2   : AES key length (16)
    ///   byte 3   : GCM IV length (12)
    ///   byte 4   : GCM tag length (16)
    ///   bytes 5-20: new AES-128 key
    /// The key is never exposed in log output.
    /// </summary>
    internal sealed class KerioKeyChangeRequest : IDisposable
    {
        public const int AesKeyLength = 16;
        public const int PayloadLength = 21;
        private byte[] _payload;

        private KerioKeyChangeRequest(byte[] payload)
        {
            _payload = payload;
        }

        public byte CipherSlot
        {
            get { return _payload == null ? (byte)0 : _payload[1]; }
        }

        public static KerioKeyChangeRequest Create(byte cipherSlot)
        {
            byte[] payload = new byte[PayloadLength];
            payload[0] = 0x01;
            payload[1] = cipherSlot;
            payload[2] = 0x10;
            payload[3] = 0x0C;
            payload[4] = 0x10;

            byte[] key = new byte[AesKeyLength];
            try
            {
                using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                    rng.GetBytes(key);
                Buffer.BlockCopy(key, 0, payload, 5, key.Length);
            }
            finally
            {
                Array.Clear(key, 0, key.Length);
            }
            return new KerioKeyChangeRequest(payload);
        }

        public byte[] GetPayloadForSend()
        {
            if (_payload == null)
                throw new ObjectDisposedException("KerioKeyChangeRequest");
            return _payload;
        }

        public byte[] GetAesKeyCopy()
        {
            if (_payload == null)
                throw new ObjectDisposedException("KerioKeyChangeRequest");
            byte[] key = new byte[AesKeyLength];
            Buffer.BlockCopy(_payload, 5, key, 0, key.Length);
            return key;
        }

        public string GetSafeDescription()
        {
            if (_payload == null) return "<disposed>";
            return "count=1, cipherSlot=" + CipherSlot + ", AES-GCM=128-bit key, IV=12, tag=16";
        }

        public void Dispose()
        {
            if (_payload != null)
            {
                Array.Clear(_payload, 0, _payload.Length);
                _payload = null;
            }
        }
    }
}
