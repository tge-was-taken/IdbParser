using System.Text.RegularExpressions;

namespace IdbParser.Tests;

/// <summary>include/idbparser.h matches the exports and struct layouts of src/IdbParser.Native.</summary>
public partial class NativeHeaderTests
{
    private static readonly Dictionary<string, string> StructNames = new()
    {
        ["idb_open_options"] = "OpenOptions",
        ["idb_write_options"] = "WriteOptions",
        ["idb_info"] = "InfoRecord",
        ["idb_segment"] = "SegmentRecord",
        ["idb_function"] = "FunctionRecord",
        ["idb_comment"] = "CommentRecordNative",
        ["idb_type"] = "TypeRecord",
        ["idb_netnode_record"] = "NetnodeRecordNative",
        ["idb_entry_point"] = "EntryPointRecord",
        ["idb_import"] = "ImportRecord",
        ["idb_til_info"] = "TilInfoRecord",
        ["idb_switch_info"] = "SwitchRecord",
    };

    private static readonly Dictionary<string, string> CTypes = new()
    {
        ["uint64_t"] = "ulong",
        ["int64_t"] = "long",
        ["uint32_t"] = "uint",
        ["int32_t"] = "int",
        ["uint16_t"] = "ushort",
        ["uint8_t"] = "byte",
        ["size_t"] = "nuint",
    };

    private static readonly Dictionary<string, string> EnumTypes = new() { ["InfoFields"] = "uint" };

    private static string GetRepoFile(string relative)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "IdbParser.slnx")))
                return Path.Combine(dir.FullName, relative);
        }
        throw new DirectoryNotFoundException("repository root not found");
    }

    private static string ReadHeader() => File.ReadAllText(GetRepoFile("include/idbparser.h"));

    private static string ReadNativeSources() =>
        string.Concat(Directory.GetFiles(GetRepoFile("src/IdbParser.Native"), "*.cs").Order(StringComparer.Ordinal).Select(File.ReadAllText));

    private static int CountParameters(string list)
    {
        list = CommentPattern().Replace(list, "").Trim();
        return list.Length == 0 || list == "void" ? 0 : list.Split(',').Length;
    }

    [Test]
    public async Task HeaderDeclaresEveryExport()
    {
        var header = FunctionPattern().Matches(ReadHeader()).ToDictionary(m => m.Groups[1].Value, m => CountParameters(m.Groups[2].Value));
        var exports = ExportPattern().Matches(ReadNativeSources()).ToDictionary(m => m.Groups[1].Value, m => CountParameters(m.Groups[2].Value));

        await Assert.That(exports.Count).IsGreaterThan(0);
        await Assert.That(header.Keys.Except(exports.Keys).Order()).IsEmpty();
        await Assert.That(exports.Keys.Except(header.Keys).Order()).IsEmpty();
        var mismatched = header.Where(pair => exports[pair.Key] != pair.Value).Select(pair => pair.Key).ToList();
        await Assert.That(mismatched).IsEmpty();
    }

    [Test]
    public async Task StructsMatchHeader()
    {
        string sources = ReadNativeSources();
        var managed = ManagedStructPattern().Matches(sources).ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value);
        var native = NativeStructPattern().Matches(ReadHeader()).ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value);

        await Assert.That(string.Join(", ", native.Keys.Order())).IsEqualTo(string.Join(", ", StructNames.Keys.Order()));
        foreach (var (cName, body) in native)
        {
            var cFields = CommentPattern().Replace(body, "")
                .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(field => field.Contains('*') ? "pointer" : CTypes[field.Split(' ')[0]])
                .ToList();
            var managedFields = ManagedFieldPattern().Matches(managed[StructNames[cName]])
                .Select(m => m.Groups[1].Value)
                .Select(type => type.EndsWith('*') ? "pointer" : EnumTypes.GetValueOrDefault(type, type))
                .ToList();
            await Assert.That(string.Join(", ", managedFields)).IsEqualTo(string.Join(", ", cFields)).Because(cName);
        }
    }

    [GeneratedRegex(@"\b(idb_\w+)\(([^)]*)\);")]
    private static partial Regex FunctionPattern();

    [GeneratedRegex(@"EntryPoint = ""(idb_\w+)""\)\]\s*public static [^(]+\(([^)]*)\)")]
    private static partial Regex ExportPattern();

    [GeneratedRegex(@"/\*.*?\*/", RegexOptions.Singleline)]
    private static partial Regex CommentPattern();

    [GeneratedRegex(@"typedef struct (\w+) \{(.*?)\} \1;", RegexOptions.Singleline)]
    private static partial Regex NativeStructPattern();

    [GeneratedRegex(@"internal (?:unsafe )?struct (\w+)\s*\{(.*?)\n\}", RegexOptions.Singleline)]
    private static partial Regex ManagedStructPattern();

    [GeneratedRegex(@"public (\S+) \w+;")]
    private static partial Regex ManagedFieldPattern();
}
