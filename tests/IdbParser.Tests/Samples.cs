namespace IdbParser.Tests;

/// <summary>Sample databases from the folders in <see cref="TestConfig"/>; tests skip when they are not set.</summary>
internal static class Samples
{
    private static TestConfig Config => TestConfig.Current;

    public const string CtData = "ctdata.o.i64";
    public const string M507Snapshot = "m507dll.elf_20260914214343.i64";
    public const string NotepadZstd = "np_z.exe.i64";

    public static string IdaTilFolder => Config.IdaTilFolder ?? Skip("IDBPARSER_IDA_TIL is not set");

    public static string GroundTruthFolder =>
        Config.WorkFolder is { } work ? Path.Combine(work, "groundtruth") : Skip("IDBPARSER_SAMPLES is not set");

    public static string P5rMain => Config.P5rMain ?? Skip("IDBPARSER_P5R_MAIN is not set");

    /// <summary>Relative paths of the .til files in the IDA til folder, or a placeholder that skips.</summary>
    public static IEnumerable<string> GetStockTils() =>
        Config.IdaTilFolder is { } folder && Directory.Exists(folder)
            ? Directory.EnumerateFiles(folder, "*.til", SearchOption.AllDirectories)
                .Select(path => Path.GetRelativePath(folder, path)).Order(StringComparer.Ordinal)
            : ["missing"];

    private static string? IdbRsFolder => Config.WorkFolder is { } work ? Path.Combine(work, "refs/idb-rs/resources/idbs") : null;

    /// <summary>File names of every sample database, or one name that skips when there are none.</summary>
    public static IEnumerable<string> All()
    {
        var names = new[] { Config.SamplesFolder, IdbRsFolder }
            .Where(folder => folder is not null && Directory.Exists(folder))
            .SelectMany(folder => Directory.EnumerateFiles(folder!, "*", SearchOption.AllDirectories))
            .Where(path => path.EndsWith(".i64", StringComparison.Ordinal) || path.EndsWith(".idb", StringComparison.Ordinal))
            .Select(path => Path.GetFileName(path))
            .Order(StringComparer.Ordinal)
            .ToList();
        return names.Count > 0 ? names : [CtData];
    }

    /// <summary>Path of a sample; skips the test when it is not found.</summary>
    public static string Get(string name)
    {
        string? idbRs = IdbRsFolder;
        string?[] folders =
        [
            Config.SamplesFolder,
            idbRs is null ? null : Path.Combine(idbRs, "kernel32"),
            idbRs,
            idbRs is null ? null : Path.Combine(idbRs, "ls"),
            idbRs is null ? null : Path.Combine(idbRs, "local"),
            idbRs is null ? null : Path.Combine(idbRs, "y0da-new"),
            Config.WorkFolder is { } work ? Path.Combine(work, "refs/python-idb/tests/data") : null,
        ];
        foreach (string? folder in folders)
        {
            if (folder is not null && File.Exists(Path.Combine(folder, name)))
                return Path.Combine(folder, name);
        }
        return Skip($"sample {name} not found");
    }

    private static string Skip(string reason)
    {
        TUnit.Core.Skip.Test(reason);
        return "";
    }
}
