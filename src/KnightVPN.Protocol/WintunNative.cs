using System;
using System.Runtime.InteropServices;

namespace KnightVPN.Protocol
{
    internal static class WintunNative
    {
        internal const int ErrorNoMoreItems = 259;
        internal const int ErrorBufferOverflow = 111;
        internal const uint WaitObject0 = 0x00000000;
        internal const uint WaitTimeout = 0x00000102;

        [DllImport("wintun.dll", CharSet = CharSet.Unicode, SetLastError = true, CallingConvention = CallingConvention.Winapi)]
        internal static extern IntPtr WintunCreateAdapter(
            string name,
            string tunnelType,
            IntPtr requestedGuid);

        [DllImport("wintun.dll", SetLastError = true, CallingConvention = CallingConvention.Winapi)]
        internal static extern void WintunCloseAdapter(IntPtr adapter);

        [DllImport("wintun.dll", SetLastError = true, CallingConvention = CallingConvention.Winapi)]
        internal static extern uint WintunGetRunningDriverVersion();

        [DllImport("wintun.dll", SetLastError = true, CallingConvention = CallingConvention.Winapi)]
        internal static extern IntPtr WintunStartSession(IntPtr adapter, uint capacity);

        [DllImport("wintun.dll", SetLastError = true, CallingConvention = CallingConvention.Winapi)]
        internal static extern void WintunEndSession(IntPtr session);

        [DllImport("wintun.dll", SetLastError = true, CallingConvention = CallingConvention.Winapi)]
        internal static extern IntPtr WintunGetReadWaitEvent(IntPtr session);

        [DllImport("wintun.dll", SetLastError = true, CallingConvention = CallingConvention.Winapi)]
        internal static extern IntPtr WintunReceivePacket(IntPtr session, out uint packetSize);

        [DllImport("wintun.dll", SetLastError = true, CallingConvention = CallingConvention.Winapi)]
        internal static extern void WintunReleaseReceivePacket(IntPtr session, IntPtr packet);

        [DllImport("wintun.dll", SetLastError = true, CallingConvention = CallingConvention.Winapi)]
        internal static extern IntPtr WintunAllocateSendPacket(IntPtr session, uint packetSize);

        [DllImport("wintun.dll", SetLastError = true, CallingConvention = CallingConvention.Winapi)]
        internal static extern void WintunSendPacket(IntPtr session, IntPtr packet);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    }
}
