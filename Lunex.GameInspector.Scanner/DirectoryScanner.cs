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
        var files = new List<ScannedFile>();
        var diagnostics = new List<ScanDiagnostic>();
        var pending = new Stack<string>();
        pending.Push(root);

        while (pending.TryPop(out string? directory))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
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
        return new(1, files, diagnostics);
    }

    private static async Task<ScannedFile> ReadFileAsync(
        string path, string relative, List<ScanDiagnostic> diagnostics, CancellationToken token)
    {
        long? size = null;
        string? hash = null;
        try
        {
            LocalPaths.CheckAncestors(Path.GetDirectoryName(path)!);
            if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
                diagnostics.Add(new("reparsePointSkipped", relative));
            else
            {
                await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.Read, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
                size = stream.Length;
                hash = Convert.ToHexStringLower(await SHA256.HashDataAsync(stream, token));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            diagnostics.Add(new(ErrorCode(ex), relative));
        }

        return new(relative, Classify(path), size, hash);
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
        ".cs" or ".lua" or ".java" or ".cpp" or ".c" or ".h" or ".js" or ".ts" => FileKind.Source,
        ".json" or ".xml" or ".ini" or ".yaml" or ".yml" or ".csv" => FileKind.Configuration,
        ".unity" or ".prefab" or ".meta" or ".asset" or ".mat" or ".anim" => FileKind.UnityAsset,
        ".png" or ".jpg" or ".jpeg" or ".dds" or ".tga" or ".webp" => FileKind.Image,
        ".wav" or ".mp3" or ".ogg" => FileKind.Audio,
        ".zip" or ".7z" or ".rar" or ".apk" => FileKind.Archive,
        ".dll" or ".exe" or ".so" or ".bin" => FileKind.Binary,
        ".txt" or ".md" => FileKind.Text,
        _ => FileKind.Unknown
    };
}
