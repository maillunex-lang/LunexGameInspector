using System.Security.Cryptography;
using Lunex.GameInspector.Core;

namespace Lunex.GameInspector.Scanner;

public sealed class DirectoryScanner
{
    public async Task<ScanResult> ScanAsync(string source, IProgress<ScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string root = LocalPaths.CheckedDirectory(source);
        using var rootGuard = OperatingSystem.IsWindows() ? DirectoryLease.Open(root) : null;
        string canonicalRoot = rootGuard?.CanonicalPath ?? root;
        var files = new List<ScannedFile>();
        var diagnostics = new List<ScanDiagnostic>();
        var pending = new Stack<string>();
        pending.Push(root);

        while (pending.TryPop(out string? directory))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var guard = OperatingSystem.IsWindows() ? DirectoryLease.Open(directory) : null;
                if (guard is not null && !IsInside(canonicalRoot, guard.CanonicalPath))
                    throw new IOException("Directory identity escaped source tree.");
                if (guard is null)
                    LocalPaths.CheckAncestors(directory);
                foreach (string entry in Directory.EnumerateFileSystemEntries(directory))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string relative = Relative(root, entry);
                    try
                    {
                        var attributes = File.GetAttributes(entry);
                        if (attributes.HasFlag(FileAttributes.ReparsePoint))
                            diagnostics.Add(new("reparsePointSkipped", relative));
                        else if (attributes.HasFlag(FileAttributes.Directory))
                            pending.Push(entry);
                        else
                        {
                            files.Add(await ReadFileAsync(entry, relative, diagnostics, cancellationToken));
                            progress?.Report(new(files.Count, relative));
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        diagnostics.Add(new(ErrorCode(ex), relative));
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                diagnostics.Add(new(ErrorCode(ex), Relative(root, directory)));
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        files.Sort((a, b) => StringComparer.Ordinal.Compare(a.RelativePath, b.RelativePath));
        diagnostics.Sort((a, b) =>
        {
            int pathOrder = StringComparer.Ordinal.Compare(a.RelativePath, b.RelativePath);
            return pathOrder != 0 ? pathOrder : StringComparer.Ordinal.Compare(a.Code, b.Code);
        });
        cancellationToken.ThrowIfCancellationRequested();
        // Version 2 adds native file identity; run metadata remains outside this inventory.
        return new(2, files, diagnostics);
    }

    private static bool IsInside(string root, string candidate)
    {
        var comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return candidate.Equals(root, comparison) ||
            candidate.StartsWith(root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar,
                comparison);
    }

    private static async Task<ScannedFile> ReadFileAsync(
        string path, string relative, List<ScanDiagnostic> diagnostics, CancellationToken token)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                // One bounded retry when file metadata changes during reading.
                // Parent guards exclude FILE_SHARE_DELETE, so a directory cannot be
                // swapped for a junction between guard acquisition and file open.
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    token.ThrowIfCancellationRequested();
                    using var parent = DirectoryLease.Open(Path.GetDirectoryName(path)!);
                    using var handle = NativeFile.OpenRead(path);
                    var before = NativeFile.Info(handle);
                    if (before.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                        before.Attributes.HasFlag(FileAttributes.Directory))
                    {
                        diagnostics.Add(new("reparsePointSkipped", relative));
                        return new(relative, Classify(path), null, null);
                    }
                    await using var stream = new FileStream(handle, FileAccess.Read, 64 * 1024,
                        isAsync: false);
                    string hash = Convert.ToHexStringLower(await SHA256.HashDataAsync(stream, token));
                    var after = NativeFile.Info(handle);
                    if (before.SameContentMetadata(after))
                        return new(relative, Classify(path), before.Size, hash, before.Id);
                }
                diagnostics.Add(new("changedDuringScan", relative));
                return new(relative, Classify(path), null, null);
            }

            LocalPaths.CheckAncestors(Path.GetDirectoryName(path)!);
            if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
            {
                diagnostics.Add(new("reparsePointSkipped", relative));
                return new(relative, Classify(path), null, null);
            }
            await using var fallback = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.Read, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
            long size = fallback.Length;
            string sha = Convert.ToHexStringLower(await SHA256.HashDataAsync(fallback, token));
            return new(relative, Classify(path), size, sha);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            diagnostics.Add(new(ErrorCode(ex), relative));
            return new(relative, Classify(path), null, null);
        }
    }

    private static string Relative(string root, string path) =>
        Path.GetRelativePath(root, path).Replace(Path.DirectorySeparatorChar, '/');

    private static string ErrorCode(Exception ex) => ex switch
    {
        UnauthorizedAccessException => "accessDenied",
        FileNotFoundException or DirectoryNotFoundException => "entryMissing",
        _ => "ioError"
    };

    private static FileKind Classify(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".cs" or ".lua" or ".java" or ".cpp" or ".c" or ".h" or ".js" or ".ts" or
        ".shader" or ".cginc" => FileKind.Source,
        ".json" or ".xml" or ".ini" or ".yaml" or ".yml" or ".csv" or ".asmdef" => FileKind.Configuration,
        ".unity" or ".prefab" or ".meta" or ".asset" or ".mat" or ".anim" => FileKind.UnityAsset,
        ".png" or ".jpg" or ".jpeg" or ".dds" or ".tga" or ".webp" => FileKind.Image,
        ".wav" or ".mp3" or ".ogg" => FileKind.Audio,
        ".zip" or ".7z" or ".rar" or ".apk" or ".bundle" or ".unity3d" => FileKind.Archive,
        ".dll" or ".exe" or ".so" or ".bin" => FileKind.Binary,
        ".txt" or ".md" => FileKind.Text,
        _ => FileKind.Unknown
    };
}
