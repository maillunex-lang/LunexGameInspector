using System.Text.Json;
using System.Text.Json.Serialization;
using Lunex.GameInspector.Core;

namespace Lunex.GameInspector.Scanner;

public static class JsonReport
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter<FileKind>(JsonNamingPolicy.CamelCase) }
    };

    public static void ValidateDestination(string source, string output) =>
        ResolveDestination(source, output);

    public static async Task SaveAsync(string source, string output, ScanResult result,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string destination = ResolveDestination(source, output);
        string temporary = Path.Combine(Path.GetDirectoryName(destination)!, $".gi-{Guid.NewGuid():N}.tmp");

        var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
            16 * 1024, FileOptions.Asynchronous);
        try
        {
            await using (stream)
                await JsonSerializer.SerializeAsync(stream, result, Options, cancellationToken);

            cancellationToken.ThrowIfCancellationRequested();
            ResolveDestination(source, destination);
            File.Move(temporary, destination, overwrite: false);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private static string ResolveDestination(string source, string output)
    {
        if (Path.EndsInDirectorySeparator(output))
            throw new ArgumentException("Output must be a file path.");

        string root = LocalPaths.CheckedDirectory(source);
        string destination = LocalPaths.FullPath(output);
        string name = Path.GetFileName(destination);
        if (name.Length == 0 || name.EndsWith('.') || name.EndsWith(' ') ||
            name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new ArgumentException("Output must be a valid file name.");

        string parent = LocalPaths.CheckedDirectory(Path.GetDirectoryName(destination)!);
        string sourceIdentity = LocalPaths.DirectoryIdentity(root);
        string parentIdentity = LocalPaths.DirectoryIdentity(parent);
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string sourcePrefix = Path.EndsInDirectorySeparator(sourceIdentity)
            ? sourceIdentity : sourceIdentity + Path.DirectorySeparatorChar;
        if (parentIdentity.Equals(sourceIdentity, comparison) || parentIdentity.StartsWith(sourcePrefix, comparison))
            throw new ArgumentException("Output must be outside the source directory.");

        if (Path.Exists(destination))
            throw new IOException("Output already exists. Choose a new file.");

        return destination;
    }
}
