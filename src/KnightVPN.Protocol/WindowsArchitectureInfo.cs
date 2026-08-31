using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace KnightVPN.Protocol
{
    public static class WindowsArchitectureInfo
    {
        private const ushort ImageFileMachineUnknown = 0x0000;
        private const ushort ImageFileMachineI386 = 0x014c;
        private const ushort ImageFileMachineAmd64 = 0x8664;
        private const ushort ImageFileMachineArm64 = 0xaa64;
        private const byte VerNtWorkstation = 0x01;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsWow64Process2(
            IntPtr processHandle,
            out ushort processMachine,
            out ushort nativeMachine);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct RtlOsVersionInfoEx
        {
            public int dwOSVersionInfoSize;
            public int dwMajorVersion;
            public int dwMinorVersion;
            public int dwBuildNumber;
            public int dwPlatformId;

            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
            public string szCSDVersion;

            public ushort wServicePackMajor;
            public ushort wServicePackMinor;
            public ushort wSuiteMask;
            public byte wProductType;
            public byte wReserved;
        }

        [DllImport("ntdll.dll", CharSet = CharSet.Unicode)]
        private static extern int RtlGetVersion(ref RtlOsVersionInfoEx versionInfo);

        public static string GetDescription()
        {
            try
            {
                ushort processMachine;
                ushort nativeMachine;
                using (Process process = Process.GetCurrentProcess())
                {
                    if (IsWow64Process2(process.Handle, out processMachine, out nativeMachine))
                    {
                        string processName = processMachine == ImageFileMachineUnknown
                            ? MachineToString(nativeMachine)
                            : MachineToString(processMachine);
                        string nativeName = MachineToString(nativeMachine);
                        if (processMachine != ImageFileMachineUnknown && processMachine != nativeMachine)
                            return processName + " process on " + nativeName + " Windows (emulated)";
                        return processName + " process on " + nativeName + " Windows";
                    }
                }
            }
            catch (EntryPointNotFoundException) { }
            catch (DllNotFoundException) { }
            catch { }

            string processFallback = IntPtr.Size == 8 ? "64-bit" : "32-bit";
            string osFallback = Environment.Is64BitOperatingSystem ? "64-bit" : "32-bit";
            return processFallback + " process on " + osFallback + " Windows";
        }

        /// <summary>
        /// Returns the user-visible operating-system identity advertised in
        /// Kerio Q_IPCONFIG, for example "Windows 11 x64" or
        /// "Windows 11 ARM64". RtlGetVersion is used instead of
        /// Environment.OSVersion so Windows 10/11 compatibility manifests do
        /// not cause version-lie results on .NET Framework 4.7.2.
        /// </summary>
        public static string GetKerioOperatingSystemDescription()
        {
            string architecture = GetNativeArchitectureName();
            try
            {
                RtlOsVersionInfoEx version = new RtlOsVersionInfoEx();
                version.dwOSVersionInfoSize = Marshal.SizeOf(typeof(RtlOsVersionInfoEx));
                int status = RtlGetVersion(ref version);
                if (status == 0)
                {
                    string product = GetWindowsProductName(
                        version.dwMajorVersion,
                        version.dwMinorVersion,
                        version.dwBuildNumber,
                        version.wProductType);
                    return product + " " + architecture;
                }
            }
            catch (EntryPointNotFoundException) { }
            catch (DllNotFoundException) { }
            catch { }

            return "Windows " + architecture;
        }

        public static string GetNativeArchitectureName()
        {
            try
            {
                ushort processMachine;
                ushort nativeMachine;
                using (Process process = Process.GetCurrentProcess())
                {
                    if (IsWow64Process2(process.Handle, out processMachine, out nativeMachine))
                        return MachineToString(nativeMachine);
                }
            }
            catch (EntryPointNotFoundException) { }
            catch (DllNotFoundException) { }
            catch { }

            if (!Environment.Is64BitOperatingSystem)
                return "x86";
            return IntPtr.Size == 8 ? "x64" : "x64";
        }

        private static string GetWindowsProductName(int major, int minor, int build, byte productType)
        {
            bool workstation = productType == VerNtWorkstation || productType == 0;

            if (major == 10)
            {
                if (!workstation)
                {
                    if (build >= 26100) return "Windows Server 2025";
                    if (build >= 20348) return "Windows Server 2022";
                    if (build >= 17763) return "Windows Server 2019";
                    if (build >= 14393) return "Windows Server 2016";
                    return "Windows Server";
                }

                return build >= 22000 ? "Windows 11" : "Windows 10";
            }

            if (major == 6)
            {
                if (!workstation)
                {
                    if (minor == 3) return "Windows Server 2012 R2";
                    if (minor == 2) return "Windows Server 2012";
                    if (minor == 1) return "Windows Server 2008 R2";
                    if (minor == 0) return "Windows Server 2008";
                }
                else
                {
                    if (minor == 3) return "Windows 8.1";
                    if (minor == 2) return "Windows 8";
                    if (minor == 1) return "Windows 7";
                    if (minor == 0) return "Windows Vista";
                }
            }

            if (major == 5 && minor == 1)
                return "Windows XP";

            return "Windows " + major + "." + minor + " build " + build;
        }

        private static string MachineToString(ushort machine)
        {
            if (machine == ImageFileMachineI386) return "x86";
            if (machine == ImageFileMachineAmd64) return "x64";
            if (machine == ImageFileMachineArm64) return "ARM64";
            if (machine == ImageFileMachineUnknown) return IntPtr.Size == 8 ? "x64" : "x86";
            return "machine 0x" + machine.ToString("X4");
        }
    }
}
