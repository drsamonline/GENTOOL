using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

[assembly: AssemblyTitle("WinCompatLaunch32")]
[assembly: AssemblyCompany("Dr. Sohil Momin, BHMS")]
[assembly: AssemblyProduct("gentool")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Dr. Sohil Momin, BHMS")]

namespace WinCompatLaunch32
{
    internal static class Native
    {
        public const uint CREATE_SUSPENDED = 0x00000004;
        public const uint MEM_COMMIT = 0x1000;
        public const uint MEM_RESERVE = 0x2000;
        public const uint MEM_RELEASE = 0x8000;
        public const uint PAGE_READWRITE = 0x04;
        public const uint INFINITE = 0xFFFFFFFF;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFOW
        {
            public uint cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public uint dwX, dwY, dwXSize, dwYSize;
            public uint dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOW lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualFreeEx(IntPtr hProcess, IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, UIntPtr nSize, out UIntPtr lpNumberOfBytesWritten);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        public static extern IntPtr GetModuleHandleA(string lpModuleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        public static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, UIntPtr dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetExitCodeThread(IntPtr hThread, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);
    }

    public static class Program
    {
        private static readonly string _GentoolAttribution = "GENTOOL::Dr. Sohil Momin, BHMS";

        private static bool IsPe32X86(string exePath, out string reason)
        {
            reason = null;
            using (var fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var br = new BinaryReader(fs))
            {
                if (fs.Length < 0x100 || br.ReadUInt16() != 0x5A4D) { reason = "Not a valid MZ executable."; return false; }
                fs.Position = 0x3C;
                uint eLfanew = br.ReadUInt32();
                if (eLfanew + 26 > fs.Length) { reason = "Truncated PE header."; return false; }
                fs.Position = eLfanew;
                if (br.ReadUInt32() != 0x00004550) { reason = "Not a PE binary."; return false; }
                ushort machine = br.ReadUInt16();
                if (machine != 0x014C) { reason = string.Format("Target is not 32-bit x86 PE32 (Machine=0x{0:X4}); wincompat32.dll only supports x86.", machine); return false; }
            }
            return true;
        }

        public static int Main(string[] args)
        {
            if (args.Length == 0)
            {
                Console.Error.WriteLine("Usage: WinCompatLaunch32.exe [--dll <path>] [--no-wait] <target_x86.exe> [args...]");
                return 1;
            }

            bool waitChild = true;
            string dllPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wincompat32.dll");
            int idx = 0;

            while (idx < args.Length && args[idx].StartsWith("--"))
            {
                if (args[idx] == "--no-wait")
                {
                    waitChild = false;
                    idx++;
                }
                else if (args[idx] == "--dll" && idx + 1 < args.Length)
                {
                    dllPath = args[idx + 1];
                    idx += 2;
                }
                else
                {
                    break;
                }
            }

            if (idx >= args.Length)
            {
                Console.Error.WriteLine("Missing target executable path.");
                return 1;
            }

            string targetExe = Path.GetFullPath(args[idx]);
            if (!File.Exists(targetExe))
            {
                Console.Error.WriteLine("Target executable not found: " + targetExe);
                return 1;
            }
            dllPath = Path.GetFullPath(dllPath);
            if (!File.Exists(dllPath))
            {
                Console.Error.WriteLine("Shim DLL not found: " + dllPath);
                return 1;
            }
            string peReason;
            if (!IsPe32X86(targetExe, out peReason))
            {
                Console.Error.WriteLine(peReason);
                return 1;
            }

            var cmdLine = new StringBuilder("\"" + targetExe + "\"");
            for (int i = idx + 1; i < args.Length; i++)
            {
                cmdLine.Append(' ');
                if (args[i].Contains(" ") && !args[i].StartsWith("\""))
                    cmdLine.Append("\"" + args[i] + "\"");
                else
                    cmdLine.Append(args[i]);
            }

            var si = new Native.STARTUPINFOW();
            si.cb = (uint)Marshal.SizeOf(typeof(Native.STARTUPINFOW));
            Native.PROCESS_INFORMATION pi;
            string workDir = Path.GetDirectoryName(targetExe);

            if (!Native.CreateProcessW(
                targetExe,
                cmdLine,
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                Native.CREATE_SUSPENDED,
                IntPtr.Zero,
                workDir,
                ref si,
                out pi))
            {
                Console.Error.WriteLine("CreateProcessW failed: Win32 error " + Marshal.GetLastWin32Error());
                return 2;
            }

            try
            {
                byte[] dllBytes = Encoding.Unicode.GetBytes(dllPath + "\0");
                IntPtr remoteMem = Native.VirtualAllocEx(
                    pi.hProcess,
                    IntPtr.Zero,
                    (UIntPtr)dllBytes.Length,
                    Native.MEM_COMMIT | Native.MEM_RESERVE,
                    Native.PAGE_READWRITE);
                if (remoteMem == IntPtr.Zero)
                    throw new Exception("VirtualAllocEx failed: " + Marshal.GetLastWin32Error());

                UIntPtr written;
                if (!Native.WriteProcessMemory(pi.hProcess, remoteMem, dllBytes, (UIntPtr)dllBytes.Length, out written))
                    throw new Exception("WriteProcessMemory failed: " + Marshal.GetLastWin32Error());

                IntPtr hK32 = Native.GetModuleHandleA("kernel32.dll");
                IntPtr pLoadLib = Native.GetProcAddress(hK32, "LoadLibraryW");
                if (pLoadLib == IntPtr.Zero)
                    throw new Exception("Could not resolve LoadLibraryW");

                uint tid;
                IntPtr hRemoteThread = Native.CreateRemoteThread(pi.hProcess, IntPtr.Zero, UIntPtr.Zero, pLoadLib, remoteMem, 0, out tid);
                if (hRemoteThread == IntPtr.Zero)
                    throw new Exception("CreateRemoteThread failed: " + Marshal.GetLastWin32Error());

                Native.WaitForSingleObject(hRemoteThread, 10000);
                uint modHandle = 0;
                Native.GetExitCodeThread(hRemoteThread, out modHandle);
                Native.CloseHandle(hRemoteThread);
                Native.VirtualFreeEx(pi.hProcess, remoteMem, UIntPtr.Zero, Native.MEM_RELEASE);

                if (modHandle == 0)
                    throw new Exception("LoadLibraryA returned NULL inside target 32-bit process.");

                Native.ResumeThread(pi.hThread);
                if (!waitChild)
                    return 0;

                Native.WaitForSingleObject(pi.hProcess, Native.INFINITE);
                uint procExit = 0;
                Native.GetExitCodeProcess(pi.hProcess, out procExit);
                return (int)procExit;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Shim injection failed: " + ex.Message);
                Native.TerminateProcess(pi.hProcess, 1);
                return 3;
            }
            finally
            {
                Native.CloseHandle(pi.hThread);
                Native.CloseHandle(pi.hProcess);
            }
        }
    }
}
