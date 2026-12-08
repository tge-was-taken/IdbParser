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

    public static string GroundTruthFolder => Path.Combine(WorkFolder, "groundtruth");

    public static string Fixture(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", name);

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
