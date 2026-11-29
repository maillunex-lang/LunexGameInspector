using System.Reflection;
using Lunex.GameInspector.Core;
using Lunex.GameInspector.Scanner;

const string help = """
    Lunex GameInspector
      help
      version
      scan <source-directory> --output <new-json-file>

    The output directory must already exist and be outside the source.
    Progress and diagnostics summary are written to stderr. Ctrl+C cancels.
    Exit codes: 0 success, 1 failure, 2 usage error, 3 scan with diagnostics, 130 cancelled.
    """;

if (args is [] or ["help"] or ["--help"] or ["-h"])
{
    Console.WriteLine(help);
    return 0;
}

if (args is ["version"] or ["--version"])
{
    Console.WriteLine(Assembly.GetExecutingAssembly().GetName().Version!.ToString(3));
    return 0;
}

if (args is not ["scan", var source, "--output", var output])
{
    Console.Error.WriteLine(help);
    return 2;
}

using var cancellation = new CancellationTokenSource();
ConsoleCancelEventHandler cancel = (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellation.Cancel();
};
Console.CancelKeyPress += cancel;

try
{
    JsonReport.ValidateDestination(source, output);
    var result = await new DirectoryScanner().ScanAsync(source, new ConsoleProgress(), cancellation.Token);
    await JsonReport.SaveAsync(source, output, result, cancellation.Token);
    Console.Error.WriteLine($"Scanned {result.Files.Count} files. Diagnostics: {result.Diagnostics.Count}.");
    return result.Diagnostics.Count == 0 ? 0 : 3;
}
catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
{
    Console.Error.WriteLine("Scan cancelled.");
    return 130;
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}
finally
{
    Console.CancelKeyPress -= cancel;
}

sealed class ConsoleProgress : IProgress<ScanProgress>
{
    private long lastUpdate = -1000;
    private readonly System.Diagnostics.Stopwatch elapsed = System.Diagnostics.Stopwatch.StartNew();

    public void Report(ScanProgress value)
    {
        long now = elapsed.ElapsedMilliseconds;
        if (now - lastUpdate < 1000)
            return;

        Console.Error.WriteLine($"Files processed: {value.FilesProcessed}");
        lastUpdate = now;
    }
}
