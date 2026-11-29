using System.Text.Json;

namespace Lunex.GameInspector.Core;

public enum Confidence { Confirmed, Inferred, Unknown }
public enum FileKind { Source, Configuration, UnityAsset, Image, Audio, Archive, Binary, Text, Unknown }

public sealed record ScannedFile(string RelativePath, FileKind Kind, long? SizeBytes, string? Sha256, string? FileIdentity = null);
public sealed record ScanDiagnostic(string Code, string RelativePath);
public sealed record ScanProgress(long FilesProcessed, string RelativePath);
public sealed record ScanResult(int SchemaVersion, IReadOnlyList<ScannedFile> Files,
    IReadOnlyList<ScanDiagnostic> Diagnostics);

public sealed record Evidence(string RelativePath, string Sha256, int? StartLine = null,
    int? EndLine = null, long? ByteOffset = null, long? ByteLength = null,
    string? Guid = null, long? FileId = null);

public sealed record AnalysisFact(string Id, string Type, JsonElement Value, Evidence Source,
    string AnalyzerId, string AnalyzerVersion, Confidence Confidence);

public sealed record AnalysisResult(IReadOnlyList<AnalysisFact> Facts,
    IReadOnlyList<ScanDiagnostic> Diagnostics);

public sealed record AnalyzerInput(ScannedFile File,
    Func<CancellationToken, ValueTask<Stream>> OpenReadAsync);

public interface IAnalyzer
{
    string Id { get; }
    string Version { get; }
    IReadOnlyCollection<string> SupportedExtensions { get; }

    // The analyzer disposes each read-only stream it opens.
    ValueTask<AnalysisResult> AnalyzeAsync(
        IAsyncEnumerable<AnalyzerInput> files, CancellationToken cancellationToken);
}
