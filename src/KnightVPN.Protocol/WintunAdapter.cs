using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace KnightVPN.Protocol
{
    /// <summary>
    /// Minimal managed wrapper for the official signed Wintun userspace API.
    /// Phase 7 uses a Layer-3 TUN adapter, which matches the IP packets carried
    /// inside the recovered Kerio UDP DATA format.
    /// </summary>
    public sealed class WintunAdapter : IDisposable
    {
        private const uint RingCapacity = 0x400000; // 4 MiB, power of two.

        private IntPtr _adapter;
        private IntPtr _session;
        private IntPtr _readEvent;

        private WintunAdapter(string name, IntPtr adapter, IntPtr session)
        {
            Name = name;
            _adapter = adapter;
            _session = session;
            _readEvent = WintunNative.WintunGetReadWaitEvent(session);
            if (_readEvent == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "WintunGetReadWaitEvent failed.");
        }

        public string Name { get; private set; }

        public static bool IsDllPresent(string baseDirectory)
        {
            if (string.IsNullOrEmpty(baseDirectory))
                return false;
            return File.Exists(Path.Combine(baseDirectory, "wintun.dll"));
        }

        public static uint GetRunningDriverVersionSafe()
        {
            try { return WintunNative.WintunGetRunningDriverVersion(); }
            catch (DllNotFoundException) { return 0; }
            catch (EntryPointNotFoundException) { return 0; }
        }

        public static WintunAdapter Create(string name)
        {
            if (string.IsNullOrWhiteSpace(name))
                throw new ArgumentException("Adapter name is required.", "name");

            IntPtr adapter = WintunNative.WintunCreateAdapter(name, "KnightVPN", IntPtr.Zero);
            if (adapter == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "WintunCreateAdapter failed. Run KnightVPN as Administrator and verify wintun.dll is next to the EXE.");

            IntPtr session = IntPtr.Zero;
            try
            {
                session = WintunNative.WintunStartSession(adapter, RingCapacity);
                if (session == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "WintunStartSession failed.");

                return new WintunAdapter(name, adapter, session);
            }
            catch
            {
                if (session != IntPtr.Zero)
                    WintunNative.WintunEndSession(session);
                WintunNative.WintunCloseAdapter(adapter);
                throw;
            }
        }

        public bool TryReadPacket(int timeoutMilliseconds, out byte[] packet)
        {
            if (_session == IntPtr.Zero)
                throw new ObjectDisposedException("WintunAdapter");
            if (timeoutMilliseconds < 0)
                timeoutMilliseconds = 0;

            packet = null;
            uint size;
            IntPtr nativePacket = WintunNative.WintunReceivePacket(_session, out size);
            if (nativePacket != IntPtr.Zero)
            {
                try
                {
                    packet = new byte[size];
                    Marshal.Copy(nativePacket, packet, 0, checked((int)size));
                    return true;
                }
                finally
                {
                    WintunNative.WintunReleaseReceivePacket(_session, nativePacket);
                }
            }

            int error = Marshal.GetLastWin32Error();
            if (error != WintunNative.ErrorNoMoreItems)
                throw new Win32Exception(error, "WintunReceivePacket failed.");

            if (timeoutMilliseconds == 0)
                return false;

            uint wait = WintunNative.WaitForSingleObject(_readEvent, (uint)timeoutMilliseconds);
            if (wait == WintunNative.WaitTimeout)
                return false;
            if (wait != WintunNative.WaitObject0)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "WaitForSingleObject on the Wintun read event failed.");

            nativePacket = WintunNative.WintunReceivePacket(_session, out size);
            if (nativePacket == IntPtr.Zero)
            {
                error = Marshal.GetLastWin32Error();
                if (error == WintunNative.ErrorNoMoreItems)
                    return false;
                throw new Win32Exception(error, "WintunReceivePacket failed after the read event was signaled.");
            }

            try
            {
                packet = new byte[size];
                Marshal.Copy(nativePacket, packet, 0, checked((int)size));
                return true;
            }
            finally
            {
                WintunNative.WintunReleaseReceivePacket(_session, nativePacket);
            }
        }

        public void WritePacket(byte[] packet)
        {
            if (_session == IntPtr.Zero)
                throw new ObjectDisposedException("WintunAdapter");
            if (packet == null)
                throw new ArgumentNullException("packet");
            if (packet.Length == 0 || packet.Length > 65535)
                throw new ArgumentOutOfRangeException("packet", "Wintun accepts 1..65535 byte IP packets.");

            IntPtr nativePacket = WintunNative.WintunAllocateSendPacket(_session, (uint)packet.Length);
            if (nativePacket == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "WintunAllocateSendPacket failed.");

            Marshal.Copy(packet, 0, nativePacket, packet.Length);
            WintunNative.WintunSendPacket(_session, nativePacket);
        }

        public void Dispose()
        {
            if (_session != IntPtr.Zero)
            {
                try { WintunNative.WintunEndSession(_session); }
                catch { }
                _session = IntPtr.Zero;
            }

            if (_adapter != IntPtr.Zero)
            {
                try { WintunNative.WintunCloseAdapter(_adapter); }
                catch { }
                _adapter = IntPtr.Zero;
            }

            _readEvent = IntPtr.Zero;
        }
    }
}
