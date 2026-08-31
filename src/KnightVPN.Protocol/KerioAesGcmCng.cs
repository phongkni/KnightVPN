using System;
using System.Runtime.InteropServices;
using System.Text;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// AES-128-GCM wrapper implemented with the Windows CNG (bcrypt.dll) API.
    /// .NET Framework 4.7.2 does not expose AesGcm, so KnightVPN uses the OS
    /// crypto provider instead of adding OpenSSL or a NuGet dependency.
    /// </summary>
    public static class KerioAesGcmCng
    {
        private const string BcryptAesAlgorithm = "AES";
        private const string BcryptChainingMode = "ChainingMode";
        private const string BcryptChainingModeGcm = "ChainingModeGCM";
        private const string BcryptObjectLength = "ObjectLength";

        private const int StatusSuccess = 0;
        private const uint AuthenticatedCipherModeInfoVersion = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct BCryptAuthenticatedCipherModeInfo
        {
            public uint cbSize;
            public uint dwInfoVersion;
            public IntPtr pbNonce;
            public uint cbNonce;
            public IntPtr pbAuthData;
            public uint cbAuthData;
            public IntPtr pbTag;
            public uint cbTag;
            public IntPtr pbMacContext;
            public uint cbMacContext;
            public uint cbAAD;
            public ulong cbData;
            public uint dwFlags;
        }

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int BCryptOpenAlgorithmProvider(
            out IntPtr phAlgorithm,
            string pszAlgId,
            string pszImplementation,
            uint dwFlags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int BCryptSetProperty(
            IntPtr hObject,
            string pszProperty,
            [In] byte[] pbInput,
            int cbInput,
            uint dwFlags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int BCryptGetProperty(
            IntPtr hObject,
            string pszProperty,
            [Out] byte[] pbOutput,
            int cbOutput,
            out int pcbResult,
            uint dwFlags);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptGenerateSymmetricKey(
            IntPtr hAlgorithm,
            out IntPtr phKey,
            IntPtr pbKeyObject,
            int cbKeyObject,
            [In] byte[] pbSecret,
            int cbSecret,
            uint dwFlags);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptEncrypt(
            IntPtr hKey,
            [In] byte[] pbInput,
            int cbInput,
            ref BCryptAuthenticatedCipherModeInfo pPaddingInfo,
            [In] byte[] pbIV,
            int cbIV,
            [Out] byte[] pbOutput,
            int cbOutput,
            out int pcbResult,
            uint dwFlags);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptDecrypt(
            IntPtr hKey,
            [In] byte[] pbInput,
            int cbInput,
            ref BCryptAuthenticatedCipherModeInfo pPaddingInfo,
            [In] byte[] pbIV,
            int cbIV,
            [Out] byte[] pbOutput,
            int cbOutput,
            out int pcbResult,
            uint dwFlags);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptDestroyKey(IntPtr hKey);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, uint dwFlags);

        public static KerioAesGcmSelfTestResult RunSelfTest()
        {
            KerioAesGcmSelfTestResult result = new KerioAesGcmSelfTestResult();

            byte[] key = new byte[16];
            byte[] iv = new byte[12];
            byte[] plaintext = new byte[16];
            byte[] expectedCiphertext = HexToBytes("0388DACE60B6A392F328C2B971B2FE78");
            byte[] expectedTag = HexToBytes("AB6E47D42CEC13BDF53A67B21257BDDF");
            byte[] ciphertext = null;
            byte[] tag = null;
            byte[] decrypted = null;

            try
            {
                Encrypt(key, iv, plaintext, out ciphertext, out tag);
                result.EncryptVectorMatched = FixedTimeEquals(ciphertext, expectedCiphertext) &&
                                              FixedTimeEquals(tag, expectedTag);
                result.CiphertextHex = KerioProtocol.ToHex(ciphertext).ToUpperInvariant();
                result.TagHex = KerioProtocol.ToHex(tag).ToUpperInvariant();

                int status;
                bool decryptOk = TryDecrypt(key, iv, expectedTag, expectedCiphertext, out decrypted, out status);
                result.DecryptStatusHex = FormatStatus(status);
                result.DecryptVectorMatched = decryptOk && FixedTimeEquals(decrypted, plaintext);
                result.Passed = result.EncryptVectorMatched && result.DecryptVectorMatched;
                result.Message = result.Passed
                    ? "Windows CNG AES-128-GCM NIST test vector passed."
                    : "Windows CNG AES-128-GCM self-test did not match the expected NIST vector.";
            }
            catch (Exception ex)
            {
                result.Passed = false;
                result.Message = ex.GetType().Name + ": " + ex.Message;
            }
            finally
            {
                Clear(key);
                Clear(iv);
                Clear(plaintext);
                Clear(expectedCiphertext);
                Clear(expectedTag);
                Clear(ciphertext);
                Clear(tag);
                Clear(decrypted);
            }

            return result;
        }

        public static void Encrypt(
            byte[] key,
            byte[] nonce,
            byte[] plaintext,
            out byte[] ciphertext,
            out byte[] tag)
        {
            ValidateArguments(key, nonce, plaintext, null, false);

            ciphertext = new byte[plaintext.Length];
            tag = new byte[16];

            int status = Crypt(true, key, nonce, tag, plaintext, ciphertext);
            if (status != StatusSuccess)
            {
                Clear(ciphertext);
                Clear(tag);
                ciphertext = null;
                tag = null;
                throw new InvalidOperationException("BCryptEncrypt failed with NTSTATUS " + FormatStatus(status) + ".");
            }
        }

        public static bool TryDecrypt(
            byte[] key,
            byte[] nonce,
            byte[] tag,
            byte[] ciphertext,
            out byte[] plaintext,
            out int ntStatus)
        {
            ValidateArguments(key, nonce, ciphertext, tag, true);

            plaintext = new byte[ciphertext.Length];
            ntStatus = Crypt(false, key, nonce, tag, ciphertext, plaintext);
            if (ntStatus != StatusSuccess)
            {
                Clear(plaintext);
                plaintext = null;
                return false;
            }

            return true;
        }

        public static string FormatStatus(int status)
        {
            return "0x" + unchecked((uint)status).ToString("X8");
        }

        private static int Crypt(
            bool encrypt,
            byte[] key,
            byte[] nonce,
            byte[] tag,
            byte[] input,
            byte[] output)
        {
            IntPtr algorithm = IntPtr.Zero;
            IntPtr keyHandle = IntPtr.Zero;
            IntPtr keyObject = IntPtr.Zero;
            int keyObjectLength = 0;
            GCHandle nonceHandle = default(GCHandle);
            GCHandle tagHandle = default(GCHandle);

            try
            {
                int status = BCryptOpenAlgorithmProvider(
                    out algorithm,
                    BcryptAesAlgorithm,
                    null,
                    0);
                if (status != StatusSuccess)
                    return status;

                byte[] mode = Encoding.Unicode.GetBytes(BcryptChainingModeGcm + "\0");
                try
                {
                    status = BCryptSetProperty(
                        algorithm,
                        BcryptChainingMode,
                        mode,
                        mode.Length,
                        0);
                }
                finally
                {
                    Clear(mode);
                }
                if (status != StatusSuccess)
                    return status;

                byte[] objectLengthBytes = new byte[4];
                int propertyBytes;
                status = BCryptGetProperty(
                    algorithm,
                    BcryptObjectLength,
                    objectLengthBytes,
                    objectLengthBytes.Length,
                    out propertyBytes,
                    0);
                if (status != StatusSuccess)
                    return status;
                if (propertyBytes < 4)
                    throw new InvalidOperationException("BCrypt ObjectLength returned fewer than 4 bytes.");

                keyObjectLength = BitConverter.ToInt32(objectLengthBytes, 0);
                Clear(objectLengthBytes);
                if (keyObjectLength <= 0)
                    throw new InvalidOperationException("BCrypt returned an invalid key object length.");

                keyObject = Marshal.AllocHGlobal(keyObjectLength);
                ZeroUnmanaged(keyObject, keyObjectLength);

                status = BCryptGenerateSymmetricKey(
                    algorithm,
                    out keyHandle,
                    keyObject,
                    keyObjectLength,
                    key,
                    key.Length,
                    0);
                if (status != StatusSuccess)
                    return status;

                nonceHandle = GCHandle.Alloc(nonce, GCHandleType.Pinned);
                tagHandle = GCHandle.Alloc(tag, GCHandleType.Pinned);

                BCryptAuthenticatedCipherModeInfo info = new BCryptAuthenticatedCipherModeInfo();
                info.cbSize = (uint)Marshal.SizeOf(typeof(BCryptAuthenticatedCipherModeInfo));
                info.dwInfoVersion = AuthenticatedCipherModeInfoVersion;
                info.pbNonce = nonceHandle.AddrOfPinnedObject();
                info.cbNonce = (uint)nonce.Length;
                info.pbAuthData = IntPtr.Zero;
                info.cbAuthData = 0;
                info.pbTag = tagHandle.AddrOfPinnedObject();
                info.cbTag = (uint)tag.Length;
                info.pbMacContext = IntPtr.Zero;
                info.cbMacContext = 0;
                info.cbAAD = 0;
                info.cbData = 0;
                info.dwFlags = 0;

                int outputBytes;
                if (encrypt)
                {
                    status = BCryptEncrypt(
                        keyHandle,
                        input,
                        input.Length,
                        ref info,
                        null,
                        0,
                        output,
                        output.Length,
                        out outputBytes,
                        0);
                }
                else
                {
                    status = BCryptDecrypt(
                        keyHandle,
                        input,
                        input.Length,
                        ref info,
                        null,
                        0,
                        output,
                        output.Length,
                        out outputBytes,
                        0);
                }

                if (status == StatusSuccess && outputBytes != output.Length)
                    throw new InvalidOperationException("BCrypt returned an unexpected output length.");

                return status;
            }
            finally
            {
                if (tagHandle.IsAllocated)
                    tagHandle.Free();
                if (nonceHandle.IsAllocated)
                    nonceHandle.Free();
                if (keyHandle != IntPtr.Zero)
                    BCryptDestroyKey(keyHandle);
                if (keyObject != IntPtr.Zero)
                {
                    if (keyObjectLength > 0)
                        ZeroUnmanaged(keyObject, keyObjectLength);
                    Marshal.FreeHGlobal(keyObject);
                }
                if (algorithm != IntPtr.Zero)
                    BCryptCloseAlgorithmProvider(algorithm, 0);
            }
        }

        private static void ValidateArguments(
            byte[] key,
            byte[] nonce,
            byte[] data,
            byte[] tag,
            bool tagRequired)
        {
            if (key == null || key.Length != 16)
                throw new ArgumentException("AES-128-GCM requires a 16-byte key.", "key");
            if (nonce == null || nonce.Length != 12)
                throw new ArgumentException("Kerio AES-GCM uses a 12-byte IV/nonce.", "nonce");
            if (data == null)
                throw new ArgumentNullException("data");
            if (tagRequired && (tag == null || tag.Length != 16))
                throw new ArgumentException("Kerio AES-GCM uses a 16-byte authentication tag.", "tag");
        }

        private static byte[] HexToBytes(string hex)
        {
            if (hex == null || (hex.Length % 2) != 0)
                throw new ArgumentException("Invalid hexadecimal input.", "hex");

            byte[] result = new byte[hex.Length / 2];
            for (int i = 0; i < result.Length; i++)
                result[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return result;
        }

        private static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length)
                return false;

            int difference = 0;
            for (int i = 0; i < a.Length; i++)
                difference |= a[i] ^ b[i];
            return difference == 0;
        }

        private static void ZeroUnmanaged(IntPtr pointer, int count)
        {
            for (int i = 0; i < count; i++)
                Marshal.WriteByte(pointer, i, 0);
        }

        private static void Clear(byte[] bytes)
        {
            if (bytes != null)
                Array.Clear(bytes, 0, bytes.Length);
        }
    }

    public sealed class KerioAesGcmSelfTestResult
    {
        public bool Passed { get; set; }
        public bool EncryptVectorMatched { get; set; }
        public bool DecryptVectorMatched { get; set; }
        public string CiphertextHex { get; set; }
        public string TagHex { get; set; }
        public string DecryptStatusHex { get; set; }
        public string Message { get; set; }
    }
}
