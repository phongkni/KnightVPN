using System;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Small replay/out-of-order window for Kerio UDP DATA sequence numbers.
    /// Phase 7 used strict monotonic ordering because it only exchanged one
    /// packet. A persistent UDP tunnel must tolerate normal packet reordering.
    /// </summary>
    public sealed class KerioSequenceWindow
    {
        private readonly object _sync = new object();
        private uint _highest;
        private ulong _bitmap;

        public uint Highest
        {
            get { lock (_sync) return _highest; }
        }

        public bool TryAccept(uint sequence)
        {
            if (sequence == 0)
                return false;

            lock (_sync)
            {
                if (_highest == 0)
                {
                    _highest = sequence;
                    _bitmap = 1UL;
                    return true;
                }

                if (sequence > _highest)
                {
                    uint delta = sequence - _highest;
                    if (delta >= 64)
                        _bitmap = 1UL;
                    else
                        _bitmap = (_bitmap << (int)delta) | 1UL;
                    _highest = sequence;
                    return true;
                }

                uint behind = _highest - sequence;
                if (behind >= 64)
                    return false;

                ulong mask = 1UL << (int)behind;
                if ((_bitmap & mask) != 0)
                    return false;

                _bitmap |= mask;
                return true;
            }
        }
    }

    /// <summary>
    /// Kerio protocol-v4 sequence numbers are scoped to the cipher generation.
    /// During Q_KEYCHANGE the peer may start the newly installed cipher slot at
    /// a low sequence number again. A single session-wide replay window would
    /// incorrectly classify those authenticated packets as old/replayed.
    ///
    /// Keep one independent replay window per cipher slot, and explicitly reset
    /// a slot whenever a new key is installed into that slot. This also makes
    /// repeated 0 -> 1 -> 0 key rotations safe when a slot is reused later.
    /// </summary>
    internal sealed class KerioCipherSequenceWindows
    {
        private readonly object _sync = new object();
        private readonly KerioSequenceWindow[] _windows = new KerioSequenceWindow[256];

        public void Reset(byte cipherSlot)
        {
            lock (_sync)
                _windows[cipherSlot] = new KerioSequenceWindow();
        }

        public bool TryAccept(byte cipherSlot, uint sequence, out uint highest)
        {
            KerioSequenceWindow window;
            lock (_sync)
            {
                window = _windows[cipherSlot];
                if (window == null)
                {
                    window = new KerioSequenceWindow();
                    _windows[cipherSlot] = window;
                }
            }

            bool accepted = window.TryAccept(sequence);
            highest = window.Highest;
            return accepted;
        }

        public uint GetHighest(byte cipherSlot)
        {
            lock (_sync)
            {
                KerioSequenceWindow window = _windows[cipherSlot];
                return window == null ? 0U : window.Highest;
            }
        }
    }
}
