using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

internal static class WindowsCtrlCancelTests
{
    public static Task CtrlBreakExit130()
    {
        if (!OperatingSystem.IsWindows() || GetConsoleWindow() == IntPtr.Zero)
            throw new SkipTestException("No attached Windows console for CTRL+BREAK.");
        return RunCtrlEventTest(useIsolatedCtrlC: false);
    }

    public static Task CtrlCExit130()
    {
        if (!OperatingSystem.IsWindows())
            throw new SkipTestException("Windows console required.");
        return RunCtrlEventTest(useIsolatedCtrlC: true);
    }

    private static Task RunCtrlEventTest(bool useIsolatedCtrlC)
    {
        string root = Directory.CreateTempSubdirectory(useIsolatedCtrlC
            ? "gi01c-ctrlc-" : "gi01c-break-").FullName;
        IntPtr process = IntPtr.Zero, thread = IntPtr.Zero;
        try
        {
            string src = Directory.CreateDirectory(Path.Combine(root, "source")).FullName;
            string output = Path.Combine(root, "report.json");
            // Synthetic tree only; sufficiently long running to register the console handler.
            for (int i = 0; i < 8000; i++)
                File.WriteAllBytes(Path.Combine(src, $"{i:D5}.txt"), []);
            string cli = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,
                "..", "..", "..", "..", "Lunex.GameInspector.Cli",
                "bin", "Release", "net10.0", "Lunex.GameInspector.Cli.exe"));
            if (!File.Exists(cli))
                throw new SkipTestException("Release CLI executable missing.");
            var startup = new StartupInfo { cb = (uint)Marshal.SizeOf<StartupInfo>() };
            var line = new StringBuilder($"\"{cli}\" scan \"{src}\" --output \"{output}\"");
            uint flags = useIsolatedCtrlC ? 0x10u : 0x200u; // NEW_CONSOLE versus NEW_PROCESS_GROUP
            if (!CreateProcess(cli, line, IntPtr.Zero, IntPtr.Zero, false, flags,
                IntPtr.Zero, root, ref startup, out var info))
                throw new SkipTestException("CreateProcess for isolated signal failed: Win32 " +
                    Marshal.GetLastWin32Error());
            process = info.hProcess;
            thread = info.hThread;
            Thread.Sleep(1200);
            if (WaitForSingleObject(process, 0) == 0)
                throw new SkipTestException("CLI finished before signal injection.");

            if (useIsolatedCtrlC)
            {
                string helperPath = Environment.ProcessPath ??
                    throw new InvalidOperationException("Unable to locate test host executable.");
                using var helper = Process.Start(new ProcessStartInfo(helperPath,
                    $"--gi-send-ctrlc {info.dwProcessId}")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                })!;
                if (!helper.WaitForExit(15000))
                    throw new InvalidOperationException("CTRL+C console helper timed out.");
                if (helper.ExitCode != 0)
                    throw new SkipTestException("Isolated CTRL+C signal not supported: " +
                        helper.StandardError.ReadToEnd());
            }
            else if (!GenerateConsoleCtrlEvent(1, info.dwProcessId))
                throw new SkipTestException("GenerateConsoleCtrlEvent(CTRL_BREAK) failed: Win32 " +
                    Marshal.GetLastWin32Error());

            if (WaitForSingleObject(process, 15000) != 0)
                throw new InvalidOperationException("CLI did not exit after signal.");
            if (!GetExitCodeProcess(process, out uint code) || code != 130)
                throw new InvalidOperationException(
                    $"{(useIsolatedCtrlC ? "CTRL+C" : "CTRL+BREAK")} expected 130, actual {code}.");
            if (File.Exists(output))
                throw new InvalidOperationException("Cancelled CLI published a report.");
            return Task.CompletedTask;
        }
        finally
        {
            if (process != IntPtr.Zero)
            {
                if (WaitForSingleObject(process, 0) != 0) TerminateProcess(process, 1);
                CloseHandle(process);
            }
            if (thread != IntPtr.Zero) CloseHandle(thread);
            try { Directory.Delete(root, recursive: true); }
            catch (IOException) { }
        }
    }

    public static int SendCtrlCFromHelper(int processId)
    {
        // Executed in a separate helper process, never in the test runner itself.
        FreeConsole();
        if (!AttachConsole((uint)processId))
        {
            Console.Error.WriteLine("AttachConsole failed: " + Marshal.GetLastWin32Error());
            return 2;
        }
        SetConsoleCtrlHandler(IntPtr.Zero, true);
        if (!GenerateConsoleCtrlEvent(0, 0))
        {
            Console.Error.WriteLine("GenerateConsoleCtrlEvent failed: " + Marshal.GetLastWin32Error());
            return 3;
        }
        Thread.Sleep(500);
        return 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public uint cb;
        public IntPtr lpReserved;
        public IntPtr lpDesktop;
        public IntPtr lpTitle;
        public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute;
        public uint dwFlags;
        public ushort wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", CharSet = CharSet.Unicode,
        ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateProcess(string applicationName, StringBuilder commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles,
        uint creationFlags, IntPtr environment, string currentDirectory,
        ref StartupInfo startup, out ProcessInfo info);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool FreeConsole();
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AttachConsole(uint processId);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
    [DllImport("kernel32.dll")] private static extern IntPtr GetConsoleWindow();
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GenerateConsoleCtrlEvent(uint control, uint processGroup);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(IntPtr process, uint exitCode);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}
