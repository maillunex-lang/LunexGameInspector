using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Lunex.GameInspector.Core;
using Lunex.GameInspector.Scanner;

if (args is ["--gi-send-ctrlc", var processId])
    return WindowsCtrlCancelTests.SendCtrlCFromHelper(int.Parse(processId));

var tests = new (string Name, Func<Task> Run)[]
{
    ("Empty tree, Unicode, nested and long paths, large file, unchanged source and repeatable JSON", Inventory),
    ("File access denied and remaining files scanned", AccessDenied),
    ("Cancellation before and during scan and before report", Cancellation),
    ("Junction loop skipped and linked roots and destinations refused", ReparsePoints),
    ("Report refuses source and existing output", OutputGuard),
    ("Windows file/directory symlinks", WindowsSecurityTests.Symlinks),
    ("NTFS mount-point reparse tag on synthetic junction", WindowsReparseTagTests.JunctionMountPointTag),
    ("Native handle guards and concurrent directory replacement", WindowsSecurityTests.HandlesAndConcurrentRename),
    ("Hardlinks and native file identity", WindowsSecurityTests.Hardlinks),
    ("SUBST, ADS, alternate Windows paths", WindowsSecurityTests.PathAliases),
    ("Concurrent file mutation and changedDuringScan", WindowsSecurityTests.ChangedWhileReading),
    ("Report save failures and rollback", WindowsSecurityTests.SaveFailures),
    ("Report output directory concurrent substitution", WindowsSecurityTests.ReportDirectorySwap),
    ("Destination collision during final report publication", WindowsSecurityTests.SaveDestinationAppearsDuringCommit),
    ("Analyzer protocol v2 evidence validation", WindowsSecurityTests.EvidenceContract),
    ("Windows CTRL+BREAK console cancellation exit 130", WindowsCtrlCancelTests.CtrlBreakExit130),
    ("Windows isolated-console CTRL+C exit 130", WindowsCtrlCancelTests.CtrlCExit130)
};

int failures = 0;
int skipped = 0;
foreach (var test in tests)
{
    try
    {
        await test.Run();
        Console.WriteLine($"PASS {test.Name}");
    }
    catch (SkipTestException ex)
    {
        skipped++;
        Console.WriteLine($"SKIP {test.Name}: {ex.Message}");
    }
    catch (Exception ex)
    {
        failures++;
        Console.Error.WriteLine($"FAIL {test.Name}: {ex}");
    }
}
Console.WriteLine($"{tests.Length - failures - skipped}/{tests.Length} passed, {skipped} skipped");
return failures == 0 ? 0 : 1;

static async Task Inventory()
{
    using var fixture = new Fixture();
    var scanner = new DirectoryScanner();
    Check((await scanner.ScanAsync(fixture.Source)).Files.Count == 0, "Empty inventory");
    string longDirectory = fixture.Source;
    for (int i = 0; i < 6; i++)
        longDirectory = Directory.CreateDirectory(Path.Combine(longDirectory, new string('а', 45))).FullName;

    string large = Path.Combine(longDirectory, "big.bin");
    using (var stream = File.Create(large))
        stream.SetLength(32L * 1024 * 1024);

    string empty = Path.Combine(fixture.Source, "пусто.txt");
    File.WriteAllBytes(empty, []);
    string unicode = Path.Combine(longDirectory, "英雄.prefab");
    File.WriteAllText(unicode, "данные");
    var before = Snapshot(fixture.Source);
    Check(unicode.Length > 260, "Long path fixture");

    var observed = new List<long>();
    var first = await scanner.ScanAsync(fixture.Source, new InlineProgress(value => observed.Add(value.FilesProcessed)));
    var second = await scanner.ScanAsync(fixture.Source);
    Check(first.Diagnostics.Count == 0 && first.Files.Count == 3, "Complete inventory");
    Check(observed.SequenceEqual(new long[] { 1, 2, 3 }), "Progress");
    var entry = first.Files.Single(file => file.RelativePath == "пусто.txt");
    Check(entry.SizeBytes == 0 && entry.Sha256 ==
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "Empty size and hash");
    Check(first.Files.Any(file => file.RelativePath.EndsWith("/英雄.prefab") &&
        file.Kind == FileKind.UnityAsset), "Unicode path and file kind");
    Check(first.Files.Any(file => file.RelativePath.EndsWith("/big.bin") &&
        file.SizeBytes == 32L * 1024 * 1024 && file.Sha256 == Hash(large)), "Large file hash");

    string a = fixture.Output("a.json");
    string b = fixture.Output("b.json");
    await JsonReport.SaveAsync(fixture.Source, a, first);
    await JsonReport.SaveAsync(fixture.Source, b, second);
    Check(File.ReadAllBytes(a).SequenceEqual(File.ReadAllBytes(b)), "JSON reproducibility");
    using var json = JsonDocument.Parse(File.ReadAllBytes(a));
    Check(json.RootElement.GetProperty("schemaVersion").GetInt32() == 2, "Versioned JSON");
    Check(before.SequenceEqual(Snapshot(fixture.Source)), "Source names, bytes, attributes and write times");
}

static async Task AccessDenied()
{
    if (!OperatingSystem.IsWindows())
        throw new PlatformNotSupportedException("This suite targets Windows.");

    using var fixture = new Fixture();
    var denied = new FileInfo(Path.Combine(fixture.Source, "denied.txt"));
    File.WriteAllText(denied.FullName, "denied fixture");
    File.WriteAllText(Path.Combine(fixture.Source, "readable.txt"), "readable fixture");
    var original = denied.GetAccessControl();
    var restricted = denied.GetAccessControl();
    using var identity = WindowsIdentity.GetCurrent();
    restricted.AddAccessRule(new FileSystemAccessRule(identity.User!, FileSystemRights.ReadData,
        AccessControlType.Deny));
    denied.SetAccessControl(restricted);

    try
    {
        var result = await new DirectoryScanner().ScanAsync(fixture.Source);
        Check(result.Diagnostics.Contains(new ScanDiagnostic("accessDenied", "denied.txt")), "ACL diagnostic");
        Check(result.Files.Single(file => file.RelativePath == "denied.txt").Sha256 == null, "Unavailable hash");
        Check(result.Files.Single(file => file.RelativePath == "readable.txt").Sha256 != null, "Scan continued");
    }
    finally
    {
        denied.SetAccessControl(original);
    }
}

static async Task Cancellation()
{
    using var fixture = new Fixture();
    File.WriteAllText(Path.Combine(fixture.Source, "fixture.txt"), "fixture");
    using var cancellation = new CancellationTokenSource();
    var scanner = new DirectoryScanner();
    await Throws<OperationCanceledException>(() => scanner.ScanAsync(fixture.Source,
        new InlineProgress(_ => cancellation.Cancel()), cancellation.Token));
    await Throws<OperationCanceledException>(() => scanner.ScanAsync(fixture.Source,
        cancellationToken: cancellation.Token));
    string output = fixture.Output("cancelled.json");
    await Throws<OperationCanceledException>(() => JsonReport.SaveAsync(fixture.Source, output,
        new ScanResult(1, [], []), cancellation.Token));
    Check(!File.Exists(output), "No report on cancellation");
}

static async Task ReparsePoints()
{
    using var fixture = new Fixture();
    string link = Path.Combine(fixture.Source, "loop");
    string alias = fixture.Output("alias");
    try
    {
        CreateJunction(link, fixture.Source);
        CreateJunction(alias, fixture.Source);
        var scanner = new DirectoryScanner();
        var result = await scanner.ScanAsync(fixture.Source);
        Check(result.Files.Count == 0 && result.Diagnostics.Contains(
            new ScanDiagnostic("reparsePointSkipped", "loop")), "Cycle skipped");
        await Throws<IOException>(() => scanner.ScanAsync(alias));
        await Throws<IOException>(() => JsonReport.SaveAsync(fixture.Source,
            Path.Combine(alias, "bad.json"), result));
    }
    finally
    {
        if (Directory.Exists(alias))
            Directory.Delete(alias);
        if (Directory.Exists(link))
            Directory.Delete(link);
    }
}

static async Task OutputGuard()
{
    using var fixture = new Fixture();
    var result = new ScanResult(1, [], []);
    var nested = Directory.CreateDirectory(Path.Combine(fixture.Source, "nested"));
    var forbidden = Path.Combine(nested.FullName, "bad.json");
    await Throws<ArgumentException>(() => JsonReport.SaveAsync(fixture.Source, forbidden, result));
    Check(!Directory.EnumerateFileSystemEntries(nested.FullName).Any(), "No files written inside source");
    var existing = fixture.Output("existing.json");
    File.WriteAllText(existing, "original");
    await Throws<IOException>(() => JsonReport.SaveAsync(fixture.Source, existing, result));
    Check(File.ReadAllText(existing) == "original", "Existing report preserved");
}

static void CreateJunction(string link, string target)
{
    using var cmd = Process.Start(new ProcessStartInfo("cmd.exe",
        $"/d /c mklink /J \"{link}\" \"{target}\"")
    {
        UseShellExecute = false,
        RedirectStandardOutput = true,
        RedirectStandardError = true
    })!;
    cmd.WaitForExit();
    Check(cmd.ExitCode == 0, cmd.StandardError.ReadToEnd());
}

static string Hash(string file)
{
    using var stream = File.OpenRead(file);
    return Convert.ToHexStringLower(SHA256.HashData(stream));
}

static IEnumerable<string> Snapshot(string root) => Directory
    .EnumerateFileSystemEntries(root, "*", SearchOption.AllDirectories)
    .Order(StringComparer.Ordinal)
    .Select(path => $"{path}|{File.GetAttributes(path)}|{File.GetLastWriteTimeUtc(path):O}|" +
        (Directory.Exists(path) ? "" : Hash(path)))
    .ToArray();

static void Check(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}

static async Task Throws<T>(Func<Task> run) where T : Exception
{
    try
    {
        await run();
    }
    catch (T)
    {
        return;
    }

    throw new InvalidOperationException($"Expected {typeof(T).Name}");
}

sealed class InlineProgress(Action<ScanProgress> update) : IProgress<ScanProgress>
{
    public void Report(ScanProgress value) => update(value);
}

sealed class Fixture : IDisposable
{
    private readonly DirectoryInfo root = Directory.CreateTempSubdirectory("gi-test-");
    public string Source => Directory.CreateDirectory(Path.Combine(root.FullName, "source")).FullName;
    public string Output(string name) => Path.Combine(root.FullName, name);
    public void Dispose() => root.Delete(recursive: true);
}
