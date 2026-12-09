namespace IdbParser.Tests;

/// <summary>Sample databases: small fixtures copied into the repo, larger ones from the work folder.</summary>
internal static class Samples
{
    private static readonly string WorkFolder =
        Environment.GetEnvironmentVariable("IDBPARSER_WORK")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local/state/idbparser-work");

    public const string CtData = "ctdata.o.i64";
    public const string M507Snapshot = "m507dll.elf_20260914214343.i64";
    public const string NotepadZstd = "np_z.exe.i64";

    /// <summary>til folder of an IDA 9.3 install: IDBPARSER_IDA_TIL, else the default install path.</summary>
    public static readonly string IdaTilFolder = Environment.GetEnvironmentVariable("IDBPARSER_IDA_TIL")
        ?? (OperatingSystem.IsWindows() ? @"C:\Program Files\IDA Professional 9.3\til" : "/mnt/c/Program Files/IDA Professional 9.3/til");

    public static string GroundTruthFolder => Path.Combine(WorkFolder, "groundtruth");

    public static string Fixture(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", name);

    /// <summary>File names of every sample database in the work folder, or the fixtures when it is missing.</summary>
    public static IEnumerable<string> All()
    {
        string[] folders = [Path.Combine(WorkFolder, "samples"), Path.Combine(WorkFolder, "refs/idb-rs/resources/idbs")];
        var names = folders.Where(Directory.Exists)
            .SelectMany(folder => Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
            .Where(path => path.EndsWith(".i64", StringComparison.Ordinal) || path.EndsWith(".idb", StringComparison.Ordinal))
            .Select(path => Path.GetFileName(path))
            .Order(StringComparer.Ordinal)
            .ToList();
        return names.Count > 0 ? names : [CtData, M507Snapshot, NotepadZstd];
    }

    /// <summary>Fixture if present, else a sample under the work folder; skips the test when neither exists.</summary>
    public static string Get(string name)
    {
        string fixture = Fixture(name);
        if (File.Exists(fixture))
            return fixture;
        string[] candidates =
        [
            Path.Combine(WorkFolder, "samples", name),
            Path.Combine(WorkFolder, "refs/idb-rs/resources/idbs/kernel32", name),
            Path.Combine(WorkFolder, "refs/idb-rs/resources/idbs", name),
            Path.Combine(WorkFolder, "refs/idb-rs/resources/idbs/ls", name),
            Path.Combine(WorkFolder, "refs/idb-rs/resources/idbs/local", name),
            Path.Combine(WorkFolder, "refs/idb-rs/resources/idbs/y0da-new", name),
            Path.Combine(WorkFolder, "refs/python-idb/tests/data", name),
        ];
        foreach (string path in candidates)
        {
            if (File.Exists(path))
                return path;
        }
        Skip.Test($"sample {name} not found");
        return "";
    }
}
