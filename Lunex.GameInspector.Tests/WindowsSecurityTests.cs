using System.Collections;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Lunex.GameInspector.Core;
using Lunex.GameInspector.Scanner;

internal sealed class SkipTestException(string message) : Exception(message);

internal static class WindowsSecurityTests
{
    public static async Task Symlinks()
    {
        using var fx = new Fx();
        string outside = fx.Outside("synthetic.txt");
        File.WriteAllText(outside, "synthetic-only");
        try
        {
            File.CreateSymbolicLink(fx.Source("filelink.txt"), outside);
            Directory.CreateSymbolicLink(fx.Source("dirlink"), fx.OutsideRoot);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new SkipTestException("SeCreateSymbolicLinkPrivilege unavailable: " + ex.Message);
        }
        var scan = await new DirectoryScanner().ScanAsync(fx.SourceRoot);
        Assert(scan.Diagnostics.Contains(new("reparsePointSkipped", "filelink.txt")), "file symlink skipped");
        Assert(scan.Diagnostics.Contains(new("reparsePointSkipped", "dirlink")), "directory symlink skipped");
        Assert(scan.Files.Count == 0, "no external symlink contents scanned");
        await MustThrowAsync<IOException>(() => JsonReport.SaveAsync(fx.SourceRoot,
            Path.Combine(fx.Source("dirlink"), "bad.json"), scan));
        Assert(!File.Exists(fx.Outside("bad.json")), "symlink output did not escape");
    }

    public static async Task HandlesAndConcurrentRename()
    {
        using var fx = new Fx();
        string child = fx.Source("guarded");
        Directory.CreateDirectory(child);
        using (var guard = DirectoryLease.Open(child))
        {
            try { Directory.Move(child, fx.Source("moved")); throw new InvalidOperationException("SINGLE RENAME SUCCEEDED WHILE LEASE ACTIVE"); } catch (IOException) { }
            int blocked = 0;
            await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() =>
            {
                try { Directory.Move(child, fx.Source("moved")); }
                catch (IOException) { Interlocked.Increment(ref blocked); }
            })));
            Assert(blocked == 20, $"guard must block concurrent replacement/rename (blocked={blocked}/20; childExists={Directory.Exists(child)} movedExists={Directory.Exists(fx.Source("moved"))})");
        }
        Directory.Move(child, fx.Source("moved"));
        Directory.Move(fx.Source("moved"), child);
        File.WriteAllText(Path.Combine(child, "safe.txt"), "safe");
        // Deliberately swap the pending child between real directory and symlink.
        // A safe scanner may report diagnostics, but must never read external content.
        string outside = fx.Outside("forbidden.txt");
        File.WriteAllText(outside, "outside-source");
        using var stop = new CancellationTokenSource();
        var writer = Task.Run(() =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    Directory.Delete(child, recursive: true);
                    Directory.CreateSymbolicLink(child, fx.OutsideRoot);
                    Directory.Delete(child);
                    Directory.CreateDirectory(child);
                    File.WriteAllText(Path.Combine(child, "safe.txt"), "safe");
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        });
        try
        {
            for (int i = 0; i < 18; i++)
            {
                var result = await new DirectoryScanner().ScanAsync(fx.SourceRoot);
                Assert(!result.Files.Any(x => x.RelativePath.Contains("forbidden",
                    StringComparison.OrdinalIgnoreCase)), "race must not traverse outside");
            }
        }
        finally
        {
            stop.Cancel();
            await writer;
        }
    }

    public static async Task Hardlinks()
    {
        using var fx = new Fx();
        string original = fx.Source("one.txt");
        string second = fx.Source("two.txt");
        File.WriteAllText(original, "same native file");
        if (!CreateHardLink(second, original, IntPtr.Zero))
            throw new SkipTestException("CreateHardLink unavailable: Win32 " + Marshal.GetLastWin32Error());
        var result = await new DirectoryScanner().ScanAsync(fx.SourceRoot);
        var one = result.Files.Single(x => x.RelativePath == "one.txt");
        var two = result.Files.Single(x => x.RelativePath == "two.txt");
        Assert(one.FileIdentity is not null && one.FileIdentity == two.FileIdentity,
            "hardlinks must have same native identity");
        Assert(one.Sha256 == two.Sha256, "hardlink hash");
        string dst = fx.Output("report.json");
        Assert(CreateHardLink(dst, original, IntPtr.Zero), "hardlink at output");
        await MustThrowAsync<IOException>(() => JsonReport.SaveAsync(fx.SourceRoot, dst, result));
        Assert(File.ReadAllText(original) == "same native file", "existing hardlink not overwritten");
    }

    public static async Task PathAliases()
    {
        using var fx = new Fx();
        File.WriteAllText(fx.Source("case.txt"), "fixture");
        var result = await new DirectoryScanner().ScanAsync(fx.SourceRoot);
        string source = fx.SourceRoot;
        string root = Path.GetPathRoot(source)!;
        await MustThrowAsync<ArgumentException>(() => JsonReport.SaveAsync(source,
            Path.Combine(source.ToUpperInvariant(), "CASE.json"), result));
        await MustThrowAsync<ArgumentException>(() => JsonReport.SaveAsync(source,
            Path.Combine(source, "..", Path.GetFileName(source), "dotdot.json"), result));
        await MustThrowAsync<ArgumentException>(() => JsonReport.SaveAsync(source,
            fx.Output("report.json:stream"), result));
        await MustThrowAsync<ArgumentException>(() => JsonReport.SaveAsync(source,
            @"\\?\" + fx.Source("extended.json"), result));
        char? available = Enumerable.Range('P', 11).Select(x => (char)x)
            .FirstOrDefault(c => !Directory.Exists(c + @":\")) is char c0 && c0 != '\0' ? c0 : null;
        if (available is not char letter)
            throw new SkipTestException("No unused drive letter for scoped SUBST fixture.");
        string drive = letter + ":";
        if (RunCmd("subst", drive + " \"" + source + "\"") != 0)
            throw new SkipTestException("SUBST unavailable under current process token.");
        try
        {
            await MustThrowAsync<ArgumentException>(() => JsonReport.SaveAsync(source,
                drive + @"\outside.json", result));
            Assert(!File.Exists(fx.Source("outside.json")), "SUBST alias did not bypass output guard");
        }
        finally
        {
            RunCmd("subst", drive + " /D");
        }
    }

    public static async Task ChangedWhileReading()
    {
        using var fx = new Fx();
        string file = fx.Source("moving.bin");
        using (var initial = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.ReadWrite))
            initial.SetLength(48L * 1024 * 1024);
        using var cancellation = new CancellationTokenSource();
        using var started = new ManualResetEventSlim();
        var writer = Task.Run(() =>
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
            started.Set();
            long size = 48L * 1024 * 1024;
            while (!cancellation.IsCancellationRequested)
            {
                size += 4096;
                stream.SetLength(size);
                stream.Flush(true);
                Thread.Sleep(1);
            }
        });
        started.Wait();
        try
        {
            var result = await new DirectoryScanner().ScanAsync(fx.SourceRoot);
            Assert(result.Diagnostics.Any(x => x.Code == "changedDuringScan"),
                "changedDuringScan when length changes through a shared writer");
            var scanned = result.Files.Single();
            Assert(scanned.Sha256 == null || scanned.FileIdentity is not null,
                "changed result cannot have untracked identity");
        }
        finally
        {
            cancellation.Cancel();
            await writer;
        }
    }

    public static async Task SaveFailures()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var fx = new Fx();
        File.WriteAllText(fx.Source("safe.txt"), "only synthetic bytes");
        var inventory = await new DirectoryScanner().ScanAsync(fx.SourceRoot);
        var unavailable = Path.Combine(fx.Root, "nonexistent", "bad.json");
        await MustThrowAsync<IOException>(() => JsonReport.SaveAsync(fx.SourceRoot, unavailable, inventory));
        string dest = fx.Output("failure.json");
        var fault = new ScanResult(2, new ExplodingFiles(), []);
        bool failed = false;
        try { await JsonReport.SaveAsync(fx.SourceRoot, dest, fault); }
        catch (Exception) { failed = true; }
        Assert(failed && !File.Exists(dest), "serialization must fail without committing output");
        Assert(!Directory.EnumerateFiles(fx.OutputRoot, ".gi-*.tmp").Any(),
            "failed serialization temp must be removed");
        var security = new DirectoryInfo(fx.OutputRoot).GetAccessControl();
        using var identity = WindowsIdentity.GetCurrent();
        var restricted = new DirectoryInfo(fx.OutputRoot).GetAccessControl();
        restricted.AddAccessRule(new FileSystemAccessRule(identity.User!,
            FileSystemRights.CreateFiles, AccessControlType.Deny));
        try
        {
            new DirectoryInfo(fx.OutputRoot).SetAccessControl(restricted);
            await MustThrowAsync<UnauthorizedAccessException>(() =>
                JsonReport.SaveAsync(fx.SourceRoot, fx.Output("denied.json"), inventory));
        }
        finally
        {
            new DirectoryInfo(fx.OutputRoot).SetAccessControl(security);
        }
        Assert(!File.Exists(fx.Output("denied.json")), "write denial fail closed");
    }

    public static async Task ReportDirectorySwap()
    {
        using var fx = new Fx();
        File.WriteAllText(fx.Source("input.txt"), "safe");
        using var list = new BlockingFiles();
        string dst = fx.Output("result.json");
        var result = new ScanResult(2, list, []);
        var save = Task.Run(() => JsonReport.SaveAsync(fx.SourceRoot, dst, result));
        try
        {
            Assert(list.Entered.Wait(TimeSpan.FromSeconds(10)), "report serializer entered with guards held");
            bool blocked = false;
            try { Directory.Move(fx.OutputRoot, Path.Combine(fx.Root, "output-moved")); }
            catch (IOException) { blocked = true; }
            Assert(blocked, "output directory cannot be swapped while report is being saved");
            Assert(Directory.Exists(fx.OutputRoot), "original output directory retained");
        }
        finally { list.Release.Set(); }
        await save;
        Assert(File.Exists(dst), "report committed outside source");
        Assert(!File.Exists(fx.Source("result.json")), "source not written during swap attempt");
    }
    public static async Task SaveDestinationAppearsDuringCommit()
    {
        using var fx = new Fx();
        File.WriteAllText(fx.Source("fixture.txt"), "synthetic");
        using var list = new BlockingFiles();
        string destination = fx.Output("raced.json");
        var result = new ScanResult(2, list, []);
        var saving = Task.Run(() => JsonReport.SaveAsync(fx.SourceRoot, destination, result));
        try
        {
            Assert(list.Entered.Wait(TimeSpan.FromSeconds(10)), "save phase started");
            File.WriteAllText(destination, "another writer won");
        }
        finally { list.Release.Set(); }
        await MustThrowAsync<IOException>(() => saving);
        Assert(File.ReadAllText(destination) == "another writer won",
            "destination collision must not overwrite concurrent result");
        Assert(!Directory.EnumerateFiles(fx.OutputRoot, ".gi-*.tmp").Any(),
            "temporary file removed after final publication collision");
    }

    public static Task EvidenceContract()
    {
        var valid = new EvidenceV2("Assets/demo.prefab.meta", new string('a', 64),
            StartByte: 0, LengthBytes: 5, StartLine: 1, EndLine: 2, UnityGuid: new string('b', 32));
        Assert(EvidenceValidationV2.IsValid(valid, 15), "valid evidence shape");
        Assert(!EvidenceValidationV2.IsValid(valid with { RelativePath = "../secret" }),
            "path traversal rejected in evidence");
        Assert(!EvidenceValidationV2.IsValid(valid with { StartByte = 14 }, 15),
            "range beyond file rejected");
        Assert(!EvidenceValidationV2.IsValid(valid with { Sha256 = "invalid" }),
            "invalid digest rejected");
        Assert(AnalyzerProtocolV2.MajorVersion == 2, "contract major version");
        string fixturePath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "docs", "examples", "GI-01C-SYNTHETIC.json"));
        using var examples = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(fixturePath));
        var descriptors = examples.RootElement.GetProperty("analyzers").EnumerateArray().ToArray();
        Assert(descriptors.Length == 4, "four synthetic analyzer contracts");
        foreach (var item in descriptors)
        {
            Assert(item.GetProperty("formats").GetArrayLength() > 0, "declared supported format");
            var ev = item.GetProperty("sample").GetProperty("evidence");
            Assert(EvidenceValidationV2.IsValid(new EvidenceV2(
                ev.GetProperty("relativePath").GetString()!, ev.GetProperty("sha256").GetString()!)),
                "synthetic proof shape");
        }
        return Task.CompletedTask;
    }

    private static int RunCmd(string executable, string args)
    {
        using var process = Process.Start(new ProcessStartInfo(executable, args)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        })!;
        process.WaitForExit();
        return process.ExitCode;
    }

    private static async Task MustThrowAsync<T>(Func<Task> action) where T : Exception
    {
        try { await action(); }
        catch (T) { return; }
        throw new InvalidOperationException("Expected " + typeof(T).Name);
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", SetLastError = true,
        CharSet = CharSet.Unicode)]
    private static extern bool CreateHardLink(string name, string existing, IntPtr security);

    private sealed class BlockingFiles : IReadOnlyList<ScannedFile>, IDisposable
    {
        public ManualResetEventSlim Entered { get; } = new(false);
        public ManualResetEventSlim Release { get; } = new(false);
        public int Count => 1;
        public ScannedFile this[int index] => new("input.txt", FileKind.Text, 4, new string('a', 64));
        public IEnumerator<ScannedFile> GetEnumerator() => Enumerate().GetEnumerator();
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
        private IEnumerable<ScannedFile> Enumerate()
        {
            Entered.Set();
            if (!Release.Wait(TimeSpan.FromSeconds(10)))
                throw new TimeoutException("Test reader timed out");
            yield return this[0];
        }
        public void Dispose() { Entered.Dispose(); Release.Dispose(); }
    }
    private sealed class ExplodingFiles : IReadOnlyList<ScannedFile>
    {
        public int Count => 1;
        public ScannedFile this[int index] => throw new IOException("synthetic serializer error");
        public IEnumerator<ScannedFile> GetEnumerator() => Fail().GetEnumerator();
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
        private static IEnumerable<ScannedFile> Fail()
        {
            yield return new ScannedFile("one.txt", FileKind.Text, 3, new string('a', 64));
            throw new IOException("synthetic serializer error");
        }
    }

    private sealed class Fx : IDisposable
    {
        public string Root { get; } =
            Directory.CreateTempSubdirectory("gi01c-windows-").FullName;
        public string SourceRoot => Path.Combine(Root, "source");
        public string OutputRoot => Path.Combine(Root, "output");
        public string OutsideRoot => Path.Combine(Root, "outside");
        public Fx()
        {
            Directory.CreateDirectory(SourceRoot);
            Directory.CreateDirectory(OutputRoot);
            Directory.CreateDirectory(OutsideRoot);
        }
        public string Source(string name) => Path.Combine(SourceRoot, name);
        public string Output(string name) => Path.Combine(OutputRoot, name);
        public string Outside(string name) => Path.Combine(OutsideRoot, name);
        public void Dispose() => Directory.Delete(Root, recursive: true);
    }
}
