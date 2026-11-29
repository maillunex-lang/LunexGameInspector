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

    public static void ValidateDestination(string source, string output)
    {
        using var validation = DestinationGuard.Open(source, output);
    }

    public static async Task SaveAsync(string source, string output, ScanResult result,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        // Both chains remain pinned with DELETE sharing excluded until publication completes.
        // This intentionally favors path safety over atomic filesystem rename. A writer holds
        // FileShare.None on the destination so readers never see partial bytes.
        using var validation = DestinationGuard.Open(source, output);
        string destination = validation.Destination;
        string temporary = Path.Combine(Path.GetDirectoryName(destination)!,
            $".gi-{Guid.NewGuid():N}.tmp");
        bool createdDestination = false;
        try
        {
            await using (var stream = new FileStream(temporary, FileMode.CreateNew,
                FileAccess.Write, FileShare.None, 16 * 1024, FileOptions.Asynchronous))
            {
                await JsonSerializer.SerializeAsync(stream, result, Options, cancellationToken);
                await stream.FlushAsync(cancellationToken);
            }
            cancellationToken.ThrowIfCancellationRequested();
            // Do not release DirectoryLease and call File.Move: it reintroduces TOCTOU.
            // Ordinary Win32 and NT rename requests conflict with a pinned directory.
            await using (var read = new FileStream(temporary, FileMode.Open,
                FileAccess.Read, FileShare.Read, 64 * 1024, FileOptions.Asynchronous))
            await using (var write = new FileStream(destination, FileMode.CreateNew,
                FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.Asynchronous))
            {
                createdDestination = true;
                await read.CopyToAsync(write, cancellationToken);
                await write.FlushAsync(cancellationToken);
            }
        }
        catch
        {
            if (createdDestination && File.Exists(destination))
                File.Delete(destination);
            throw;
        }
        finally
        {
            if (File.Exists(temporary))
                File.Delete(temporary);
        }
    }

    private sealed class DestinationGuard : IDisposable
    {
        private readonly DirectoryLease? sourceLease;
        private readonly DirectoryLease? outputLease;
        public string Destination { get; }

        private DestinationGuard(string destination, DirectoryLease? sourceLease,
            DirectoryLease? outputLease)
        {
            Destination = destination;
            this.sourceLease = sourceLease;
            this.outputLease = outputLease;
        }

        public static DestinationGuard Open(string source, string output)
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
            DirectoryLease? rootLease = null;
            DirectoryLease? parentLease = null;
            try
            {
                if (OperatingSystem.IsWindows())
                {
                    rootLease = DirectoryLease.Open(root);
                    parentLease = DirectoryLease.Open(parent);
                }
                string sourceIdentity = rootLease?.CanonicalPath ?? LocalPaths.DirectoryIdentity(root);
                string parentIdentity = parentLease?.CanonicalPath ?? LocalPaths.DirectoryIdentity(parent);
                var comparison = OperatingSystem.IsWindows()
                    ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                string sourcePrefix = Path.EndsInDirectorySeparator(sourceIdentity)
                    ? sourceIdentity : sourceIdentity + Path.DirectorySeparatorChar;
                if (parentIdentity.Equals(sourceIdentity, comparison) ||
                    parentIdentity.StartsWith(sourcePrefix, comparison))
                    throw new ArgumentException("Output must be outside the source directory.");
                if (Path.Exists(destination))
                    throw new IOException("Output already exists. Choose a new file.");
                return new DestinationGuard(destination, rootLease, parentLease);
            }
            catch
            {
                parentLease?.Dispose();
                rootLease?.Dispose();
                throw;
            }
        }

        public void Dispose()
        {
            outputLease?.Dispose();
            sourceLease?.Dispose();
        }
    }
}
