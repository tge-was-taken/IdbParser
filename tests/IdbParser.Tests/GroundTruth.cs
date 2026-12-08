using System.Text.Json;

namespace IdbParser.Tests;

/// <summary>
/// JSON exported by scripts/groundtruth/export.py from IDA 9.3, one folder per sample under the
/// work folder. Tests that use it skip when the folder or the database is missing.
/// </summary>
internal sealed class GroundTruth
{
    public static readonly IReadOnlyDictionary<string, string> Databases = new Dictionary<string, string>
    {
        ["np_u"] = "np_u.exe.i64",
        ["ctdata"] = Samples.CtData,
        ["m507dll"] = Samples.M507Snapshot,
        ["gta3"] = "SLUS_200.62.noreloc.i64",
        ["Devil4"] = "Devil4.elf.i64",
        ["kernel32-v5.0"] = "kernel32-v5.0.idb",
        ["kernel32-v6.3"] = "kernel32-v6.3.idb",
        ["kernel32-v7.5"] = "kernel32-v7.5.idb",
        ["func_comment"] = "func_comment.idb",
        ["small-antpost"] = "ant-post-comments/small.idb",
    };

    private readonly string folder;

    private GroundTruth(string sample, string folder, string database)
    {
        Sample = sample;
        this.folder = folder;
        DatabasePath = database;
    }

    public string Sample { get; }
    public string DatabasePath { get; }

    /// <summary>True for databases that IDA 9.3 had to upgrade before exporting, so some values differ.</summary>
    public bool IsUpgraded => Sample.StartsWith("kernel32", StringComparison.Ordinal) || Sample is "func_comment" or "small-antpost" or "Devil4";

    public static GroundTruth Load(string sample)
    {
        string folder = Path.Combine(Samples.GroundTruthFolder, sample);
        if (!File.Exists(Path.Combine(folder, "info.json")))
            Skip.Test($"no ground truth for {sample}");
        return new GroundTruth(sample, folder, Samples.Get(Databases[sample]));
    }

    public JsonDocument Read(string area) => JsonDocument.Parse(File.ReadAllBytes(Path.Combine(folder, area + ".json")));

    public static IEnumerable<string> All() => Databases.Keys;
}

/// <summary>Collects differences so a test reports them all at once.</summary>
internal sealed class Diff
{
    private readonly List<string> items = [];

    public int Count => items.Count;

    public void Add(string text) => items.Add(text);

    public void Check<T>(string what, T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            items.Add($"{what}: expected {expected}, got {actual}");
    }

    public override string ToString() => ToString(20);

    public string ToString(int limit) => $"{items.Count} differences:\n" + string.Join("\n", items.Take(limit));
}
