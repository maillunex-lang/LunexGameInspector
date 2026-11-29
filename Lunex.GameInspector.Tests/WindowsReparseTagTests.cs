using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Lunex.GameInspector.Scanner;
using Lunex.GameInspector.Core;

internal static class WindowsReparseTagTests
{
    public static async Task JunctionMountPointTag()
    {
        if (!OperatingSystem.IsWindows()) throw new SkipTestException("Windows only.");
        string root = Directory.CreateTempSubdirectory("gi01c-tag-").FullName;
        try
        {
            string source = Directory.CreateDirectory(Path.Combine(root, "source")).FullName;
            string external = Directory.CreateDirectory(Path.Combine(root, "outside")).FullName;
            File.WriteAllText(Path.Combine(external, "synthetic-only.txt"), "test");
            string link = Path.Combine(source, "junction");
            using var proc = Process.Start(new ProcessStartInfo("cmd.exe",
                $"/d /c mklink /J \"{link}\" \"{external}\"")
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            })!;
            proc.WaitForExit();
            if (proc.ExitCode != 0)
                throw new SkipTestException("mklink /J unavailable: " + proc.StandardError.ReadToEnd());
            using var handle = CreateFile(@"\\?\" + link, 0x80,
                FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero,
                FileMode.Open, 0x02000000 | 0x00200000, IntPtr.Zero);
            if (handle.IsInvalid)
                throw new InvalidOperationException("Cannot inspect junction reparse tag.");
            var data = new byte[16 * 1024];
            if (!DeviceIoControl(handle, 0x000900A8, IntPtr.Zero, 0, data,
                data.Length, out _, IntPtr.Zero))
                throw new InvalidOperationException("FSCTL_GET_REPARSE_POINT rejected.");
            uint tag = BitConverter.ToUInt32(data, 0);
            if (tag != 0xA0000003u)
                throw new InvalidOperationException($"Expected IO_REPARSE_TAG_MOUNT_POINT, received 0x{tag:x8}");
            var scan = await new DirectoryScanner().ScanAsync(source);
            if (!scan.Diagnostics.Contains(new ScanDiagnostic("reparsePointSkipped", "junction")) ||
                scan.Files.Count != 0)
                throw new InvalidOperationException("Mount-point-tag junction traversal not refused.");
        }
        finally
        {
            string linkPath = Path.Combine(root, "source", "junction");
            if (Directory.Exists(linkPath)) Directory.Delete(linkPath);
            Directory.Delete(root, recursive: true);
        }
    }

    [DllImport("kernel32.dll", EntryPoint="CreateFileW", CharSet=CharSet.Unicode,
        ExactSpelling=true, SetLastError=true)]
    private static extern SafeFileHandle CreateFile(string file, uint access, FileShare share,
        IntPtr sec, FileMode mode, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool DeviceIoControl(SafeFileHandle handle, uint control,
        IntPtr input, int inputSize, byte[] output, int outputSize,
        out int returned, IntPtr overlap);
}
