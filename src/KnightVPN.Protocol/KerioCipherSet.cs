using System;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Holds the small set of AES-GCM keys that can coexist during Kerio
    /// protocol-v4 re-key. Keys are indexed by the cipher-slot byte carried in
    /// each UDP DATA datagram. The old key remains available for inbound UDP
    /// packets that were already in flight when the primary slot changed.
    /// </summary>
    internal sealed class KerioCipherSet : IDisposable
    {
        private readonly object _sync = new object();
        private readonly byte[][] _keys = new byte[256][];
        private byte _primarySlot;
        private bool _hasPrimary;
        private bool _disposed;

        public void AddInitial(byte slot, byte[] key)
        {
            ValidateKey(key);
            lock (_sync)
            {
                ThrowIfDisposed();
                ReplaceKey(slot, key);
                _primarySlot = slot;
                _hasPrimary = true;
            }
        }

        public void AddSecondary(byte slot, byte[] key)
        {
            ValidateKey(key);
            lock (_sync)
            {
                ThrowIfDisposed();
                ReplaceKey(slot, key);
            }
        }

        public void Promote(byte slot)
        {
            lock (_sync)
            {
                ThrowIfDisposed();
                if (_keys[slot] == null)
                    throw new InvalidOperationException("Cannot promote an unknown Kerio cipher slot.");
                _primarySlot = slot;
                _hasPrimary = true;
            }
        }

        public byte PrimarySlot
        {
            get
            {
                lock (_sync)
                {
                    ThrowIfDisposed();
                    if (!_hasPrimary)
                        throw new InvalidOperationException("No primary Kerio cipher is configured.");
                    return _primarySlot;
                }
            }
        }

        public byte GetAlternateSlot()
        {
            byte current = PrimarySlot;
            return current == 0 ? (byte)1 : (byte)0;
        }

        public byte[] GetPrimaryKeyReference(out byte slot)
        {
            lock (_sync)
            {
                ThrowIfDisposed();
                if (!_hasPrimary || _keys[_primarySlot] == null)
                    throw new InvalidOperationException("No primary Kerio cipher is configured.");
                slot = _primarySlot;
                return _keys[_primarySlot];
            }
        }

        public bool TryGetKeyReference(byte slot, out byte[] key)
        {
            lock (_sync)
            {
                ThrowIfDisposed();
                key = _keys[slot];
                return key != null;
            }
        }

        private void ReplaceKey(byte slot, byte[] key)
        {
            byte[] copy = new byte[key.Length];
            Buffer.BlockCopy(key, 0, copy, 0, key.Length);
            if (_keys[slot] != null)
                Array.Clear(_keys[slot], 0, _keys[slot].Length);
            _keys[slot] = copy;
        }

        private static void ValidateKey(byte[] key)
        {
            if (key == null || key.Length != 16)
                throw new ArgumentException("Kerio AES-GCM requires a 16-byte key.", "key");
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException("KerioCipherSet");
        }

        public void Dispose()
        {
            lock (_sync)
            {
                if (_disposed) return;
                for (int i = 0; i < _keys.Length; i++)
                {
                    if (_keys[i] != null)
                    {
                        Array.Clear(_keys[i], 0, _keys[i].Length);
                        _keys[i] = null;
                    }
                }
                _disposed = true;
            }
        }
    }
}
