using System.Text.Json;

namespace Lunex.GameInspector.Core;

/// <summary>Protocol v2 models. Requested limits are declarations, not a sandbox.</summary>
public static class AnalyzerProtocolV2
{
    public const int MajorVersion = 2;
    public const int MinorVersion = 0;
}

public sealed record FormatSignature(long Offset, string HexBytes);
public sealed record AnalyzerFormat(string FormatId, IReadOnlyList<string> Extensions,
    IReadOnlyList<FormatSignature> Signatures, IReadOnlyList<string> SupportedVersions);
public sealed record AnalyzerDescriptor(string Id, string Version, int ProtocolMajor,
    IReadOnlyList<AnalyzerFormat> Formats, bool DeterministicOutput);
public sealed record AnalyzerLimits(long MaxBytesPerFile, long MaxTotalReadBytes,
    TimeSpan MaxDuration, long MaxMemoryBytes, int MaxParallelism,
    int MaxEmittedItems, int MaxArchiveDepth);

public enum AnalyzerEventKind { Fact, Relation, Diagnostic, Checkpoint, Completed }
public enum AnalysisCompletion { Complete, Partial, Cancelled, Failed }
public sealed record EvidenceV2(string RelativePath, string Sha256,
    long? StartByte = null, long? LengthBytes = null,
    int? StartLine = null, int? EndLine = null,
    string? UnityGuid = null, long? UnityFileId = null);
public sealed record TypedAnalysisFact(string Id, string TypeId, JsonElement Value,
    EvidenceV2 Evidence, Confidence Confidence);
public sealed record TypedAnalysisRelation(string SourceFactId, string TargetFactId,
    string RelationTypeId, EvidenceV2 Evidence, Confidence Confidence);
public sealed record AnalyzerDiagnosticV2(string Code, string? RelativePath, string Message,
    bool Recoverable);
public sealed record AnalyzerEventV2(long Sequence, AnalyzerEventKind Kind,
    TypedAnalysisFact? Fact = null, TypedAnalysisRelation? Relation = null,
    AnalyzerDiagnosticV2? Diagnostic = null, AnalysisCompletion? Completion = null);

public sealed record AnalyzerInputV2(ScannedFile File,
    Func<CancellationToken, ValueTask<Stream>> OpenReadAsync);

/// <summary>
/// Emit results via a callback that can await a bounded host-owned channel.
/// Hosts must independently enforce actual resource limits and OS isolation.
/// </summary>
public interface IAnalyzerV2
{
    AnalyzerDescriptor Descriptor { get; }
    Task RunAsync(IAsyncEnumerable<AnalyzerInputV2> files, AnalyzerLimits requestedLimits,
        Func<AnalyzerEventV2, CancellationToken, ValueTask> emitAsync,
        CancellationToken cancellationToken);
}

public static class EvidenceValidationV2
{
    public static bool IsValid(EvidenceV2 evidence, long? knownFileLength = null)
    {
        if (string.IsNullOrWhiteSpace(evidence.RelativePath) ||
            Path.IsPathRooted(evidence.RelativePath) || evidence.RelativePath.Contains('\\') || evidence.RelativePath.Contains(':') ||
            evidence.RelativePath.Split('/').Any(s => s is "" or "." or "..") ||
            evidence.Sha256 is null || evidence.Sha256.Length != 64 || !evidence.Sha256.All(Uri.IsHexDigit))
            return false;
        if (evidence.StartByte is < 0 || evidence.LengthBytes is < 0 ||
            evidence.StartLine is < 1 || evidence.EndLine is < 1 ||
            evidence.StartByte.HasValue != evidence.LengthBytes.HasValue ||
            evidence.StartLine.HasValue != evidence.EndLine.HasValue ||
            evidence.StartLine > evidence.EndLine)
            return false;
        if (evidence.StartByte.HasValue &&
            (evidence.StartByte > long.MaxValue - evidence.LengthBytes!.Value ||
             (knownFileLength.HasValue && evidence.StartByte + evidence.LengthBytes > knownFileLength)))
            return false;
        if (evidence.UnityGuid is not null &&
            (evidence.UnityGuid.Length != 32 || !evidence.UnityGuid.All(Uri.IsHexDigit)))
            return false;
        return true;
    }
}
