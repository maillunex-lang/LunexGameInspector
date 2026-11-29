using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Lunex.GameInspector.Scanner;

/// <summary>
/// Windows directory-handle guard. Every component from the drive root is opened
/// OPEN_REPARSE_POINT with FILE_SHARE_DELETE excluded, and held until disposal.
/// Rename/delete/replacement of any guarded ancestor therefore fails while in use.
/// It cannot prevent ordinary mutations of file contents by a writer already open.
/// </summary>
internal sealed class DirectoryLease : IDisposable
{
    private readonly List<SafeFileHandle> handles = [];
    public string CanonicalPath { get; private set; } = "";
    internal SafeFileHandle NativeHandle => handles[^1];

    private DirectoryLease() { }

    public static DirectoryLease Open(string path)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows guard required.");
        string full = LocalPaths.FullPath(path);
        var lease = new DirectoryLease();
        try
        {
            string current = Path.GetPathRoot(full)!;
            lease.Add(current);
            string rest = full[current.Length..];
            foreach (string part in rest.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
            {
                current = Path.Combine(current, part);
                lease.Add(current);
            }
            return lease;
        }
        catch
        {
            lease.Dispose();
            throw;
        }
    }

    private void Add(string path)
    {
        var handle = NativeFile.OpenDirectory(path);
        try
        {
            var info = NativeFile.Info(handle);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Reparse points are not allowed in directory paths.");
            string actual = NativeFile.FinalPath(handle);
            if (handles.Count > 0)
            {
                string prefix = CanonicalPath.EndsWith('\\') ? CanonicalPath : CanonicalPath + "\\";
                if (!actual.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Directory ancestry changed while locking.");
            }
            handles.Add(handle);
            CanonicalPath = actual;
        }
        catch { handle.Dispose(); throw; }
    }

    public void Dispose()
    {
        for (int i = handles.Count - 1; i >= 0; i--)
            handles[i].Dispose();
        handles.Clear();
    }
}

internal readonly record struct NativeIdentity(uint VolumeSerial, ulong FileIndex,
    long Size, long WriteTime, FileAttributes Attributes)
{
    public string Id => $"{VolumeSerial:x8}:{FileIndex:x16}";
    public bool SameContentMetadata(NativeIdentity other) =>
        VolumeSerial == other.VolumeSerial && FileIndex == other.FileIndex &&
        Size == other.Size && WriteTime == other.WriteTime;
}

internal static class NativeFile
{
    private const uint GenericRead = 0x80000000;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileFlagSequentialScan = 0x08000000;
    private const uint FileNameVolumeGuid = 1;

    internal static SafeFileHandle OpenDirectory(string path) =>
        Open(path, 0x1, FileShare.Read, FileFlagBackupSemantics | FileFlagOpenReparsePoint);

    internal static SafeFileHandle OpenRead(string path) =>
        Open(path, GenericRead, FileShare.ReadWrite, FileFlagOpenReparsePoint | FileFlagSequentialScan);

    private static SafeFileHandle Open(string path, uint access, FileShare share, uint flags)
    {
        // Prefix is internal only: user-provided extended/UNC/ADS paths remain refused.

        SafeFileHandle h = CreateFile(@"\\?\" + path, access, share, IntPtr.Zero,
            FileMode.Open, flags, IntPtr.Zero);
        if (h.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            h.Dispose();
            throw error switch
            {
                5 => new UnauthorizedAccessException($"Access denied opening path (Win32 {error})."),
                2 => new FileNotFoundException("Entry missing during safe open."),
                3 => new DirectoryNotFoundException("Directory missing during safe open."),
                _ => new IOException($"Cannot safely open entry (Win32 {error}: {new Win32Exception(error).Message}).")
            };
        }
        return h;
    }

    internal static NativeIdentity Info(SafeFileHandle handle)
    {
        if (!GetFileInformationByHandle(handle, out var info))
            throw new IOException($"File identity unavailable (Win32 {Marshal.GetLastWin32Error()}).");
        ulong fileId = ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;
        long size = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
        long stamp = ((long)info.LastWriteTime.High << 32) | info.LastWriteTime.Low;
        return new NativeIdentity(info.VolumeSerialNumber, fileId, size, stamp,
            (FileAttributes)info.FileAttributes);
    }

    internal static string FinalPath(SafeFileHandle handle)
    {
        var buffer = new System.Text.StringBuilder(32768);
        uint length = GetFinalPathNameByHandle(handle, buffer, (uint)buffer.Capacity, FileNameVolumeGuid);
        if (length == 0 || length >= buffer.Capacity)
            throw new IOException("Cannot resolve verified directory identity.");
        return Path.TrimEndingDirectorySeparator(buffer.ToString());
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeTime { public uint Low; public uint High; }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeByHandleInformation
    {
        public uint FileAttributes;
        public NativeTime CreationTime;
        public NativeTime LastAccessTime;
        public NativeTime LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode,
        ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, FileShare share,
        IntPtr security, FileMode mode, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle,
        out NativeByHandleInformation info);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW",
        CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle,
        System.Text.StringBuilder buffer, uint capacity, uint flags);
}
