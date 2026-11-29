using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Lunex.GameInspector.Scanner;

internal static class LocalPaths
{
    internal static string FullPath(string path)
    {
        string full = Path.GetFullPath(path);
        if (OperatingSystem.IsWindows())
        {
            string root = Path.GetPathRoot(full)!;
            if (root.Length != 3 || root[1] != ':' ||
                full.AsSpan(2).Contains(':') || new DriveInfo(root).DriveType == DriveType.Network)
                throw new ArgumentException("Use a local drive path without NTFS stream syntax.");
        }

        return Path.TrimEndingDirectorySeparator(full);
    }

    internal static string CheckedDirectory(string path)
    {
        string full = FullPath(path);
        CheckAncestors(full);
        if (!Directory.Exists(full))
            throw new DirectoryNotFoundException("Directory does not exist.");

        return full;
    }

    internal static void CheckAncestors(string path)
    {
        var ancestors = new Stack<string>();
        for (var directory = new DirectoryInfo(path); directory != null; directory = directory.Parent)
            ancestors.Push(directory.FullName);

        while (ancestors.TryPop(out string? directory))
        {
            if (File.GetAttributes(directory).HasFlag(FileAttributes.ReparsePoint))
                throw new IOException("Reparse points are not allowed in directory paths.");
        }
    }

    internal static string DirectoryIdentity(string path)
    {
        if (!OperatingSystem.IsWindows())
            return path;

        const uint backupSemantics = 0x02000000;
        const uint openReparsePoint = 0x00200000;
        const uint volumeNameGuid = 1;
        using var handle = CreateFile(@"\\?\" + path, 0,
            FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero,
            FileMode.Open, backupSemantics | openReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
            throw new IOException("Could not open directory for path validation.");

        var resolved = new StringBuilder(32768);
        uint length = GetFinalPathNameByHandle(handle, resolved, (uint)resolved.Capacity, volumeNameGuid);
        if (length == 0 || length >= resolved.Capacity)
            throw new IOException("Could not resolve the local directory identity.");

        return Path.TrimEndingDirectorySeparator(resolved.ToString());
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, FileShare share,
        IntPtr security, FileMode mode, uint flags, IntPtr template);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW",
        CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandle(
        SafeFileHandle handle, StringBuilder path, uint capacity, uint flags);
}
