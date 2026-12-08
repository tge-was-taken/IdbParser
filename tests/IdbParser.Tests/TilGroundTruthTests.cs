using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using IdbParser.Til;

namespace IdbParser.Tests;

/// <summary>Compares TIL names, ordinals, sizes and printed declarations with IDA 9.3 (scripts/groundtruth).</summary>
public partial class TilGroundTruthTests
{
    private static readonly string IdaTilFolder =
        Environment.GetEnvironmentVariable("IDBPARSER_IDA_TIL") ?? "/mnt/c/Program Files/IDA Professional 9.3/til";

    [Test]
    [Arguments("np_u")]
    [Arguments("ctdata")]
    [Arguments("gta3")]
    [Arguments("Devil4")]
    [Arguments("kernel32-v5.0")]
    [Arguments("kernel32-v6.3")]
    [Arguments("kernel32-v7.5")]
    public async Task LocalTypesMatch(string sample)
    {
        var truth = GroundTruth.Load(sample);
        using var idb = IdbFile.Open(truth.DatabasePath);
        using var json = truth.Read("types");
        var til = idb.LocalTypes;
        var diff = new Diff();
        var accepted = new Diff();
        if (til is null)
        {
            diff.Check("types", json.RootElement.GetArrayLength(), 0);
        }
        else
        {
            til.LoadBases([IdaTilFolder]);
            CompareTypes(til, json.RootElement, byOrdinal: true, diff, truth.IsUpgraded ? accepted : null);
        }
        await Report(sample, diff, accepted);
    }

    [Test]
    [Arguments("3dpinball", "3dpinball-ps2.elf.til")]
    [Arguments("3dpinball-x64host", "3dpinball-ps2.elf.til")]
    [Arguments("gnulnx_x64", "pc/gnulnx_x64.til")]
    [Arguments("ntapi64_win10", "pc/ntapi64_win10.til")]
    public async Task TilFileMatches(string sample, string file)
    {
        string folder = Path.Combine(Samples.GroundTruthFolder, "til-" + sample);
        if (!File.Exists(Path.Combine(folder, "types.json")))
            Skip.Test($"no ground truth for til-{sample}");
        string path = file.Contains('/') ? Path.Combine(IdaTilFolder, file) : Samples.Get(file);
        if (!File.Exists(path))
            Skip.Test($"{path} not found");

        using var til = TilFile.Open(path);
        til.LoadBases([IdaTilFolder]);
        // IDA sizes and prints a loaded TIL with the compiler settings of the host database.
        using (var info = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(folder, "til.json"))))
        {
            var root = info.RootElement;
            til.Compiler = (CompilerId)(root.GetProperty("host_cc_id").GetByte() & 0x7F);
            til.PointerSize = TilHeader.GetPointerSize(root.GetProperty("host_cc_cm").GetByte(), til.Header.SizeInt);
        }
        var diff = new Diff();
        using (var types = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(folder, "types.json"))))
            CompareTypes(til, types.RootElement, byOrdinal: false, diff);
        using (var symbols = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(folder, "symbols.json"))))
            CompareSymbols(til, symbols.RootElement, diff);
        await Report("til-" + sample, diff);
    }

    private static async Task Report(string sample, Diff diff, Diff? accepted = null)
    {
        if (diff.Count > 0 || accepted?.Count > 0)
        {
            string dir = Path.Combine(AppContext.BaseDirectory, "TilDiffs");
            Directory.CreateDirectory(dir);
            string text = diff.ToString(int.MaxValue);
            if (accepted?.Count > 0)
                text += "\n\naccepted " + accepted.ToString(int.MaxValue);
            await File.WriteAllTextAsync(Path.Combine(dir, sample + ".txt"), text);
        }
        await Assert.That(diff.Count).IsEqualTo(0).Because(diff.ToString());
    }

    // IDA 9 converts the struct and enum netnodes of older databases into local types when it
    // upgrades them, and rewrites some stored types (enum sign and output attributes, typedef and
    // enum swapped, packed copies of base classes). Those types are not in, or differ from, the
    // stored TIL section, so for upgraded samples they go to 'upgraded' instead of failing.
    private static void CompareTypes(TilFile til, JsonElement records, bool byOrdinal, Diff diff, Diff? upgraded = null)
    {
        var printer = new TypePrinter(til);
        int expectedCount = 0;
        foreach (var record in records.EnumerateArray())
        {
            string name = record.GetProperty("name").GetString()!;
            if (!record.TryGetProperty("type", out var typeHex) || typeHex.ValueKind != JsonValueKind.String)
                continue;
            expectedCount++;
            int index;
            if (byOrdinal)
            {
                ulong ordinal = record.GetProperty("ordinal").GetUInt64();
                index = til.IndexOfOrdinal(ordinal);
                if (index < 0)
                {
                    (upgraded ?? diff).Add($"#{ordinal} {name}: not found");
                    continue;
                }
                diff.Check($"#{ordinal} name", name, til.Types[index].GetName());
            }
            else
            {
                index = til.Types.IndexOf(name);
                if (index < 0)
                {
                    diff.Add($"{name}: not found");
                    continue;
                }
            }
            var entry = til.Types[index];
            string storedHex = Convert.ToHexStringLower(entry.TypeString);
            if (upgraded is not null && typeHex.GetString() != storedHex)
            {
                upgraded.Add($"{name} type: expected {typeHex.GetString()}, got {storedHex}");
                continue;
            }
            diff.Check($"{name} type", typeHex.GetString(), storedHex);
            CompareDecoded(til, name, record, () => til.GetType(index), printer, expandReference: false, diff);
        }
        if (byOrdinal)
            (upgraded ?? diff).Check("type count", expectedCount, til.Types.Count);
    }

    private static void CompareSymbols(TilFile til, JsonElement records, Diff diff)
    {
        var printer = new TypePrinter(til);
        int expected = 0;
        foreach (var record in records.EnumerateArray())
        {
            string name = record.GetProperty("name").GetString()!;
            expected++;
            int index = til.Symbols.IndexOf(name);
            if (index < 0)
            {
                diff.Add($"symbol {name}: not found");
                continue;
            }
            CompareDecoded(til, "symbol " + name, record, () => til.Decode(til.Symbols[index]), printer, expandReference: true, diff);
        }
        diff.Check("symbol count", expected, til.Symbols.Count);
    }

    private static void CompareDecoded(TilFile til, string what, JsonElement record, Func<TilType> decode, TypePrinter printer, bool expandReference, Diff diff)
    {
        TilType type;
        try
        {
            type = decode();
        }
        catch (InvalidDataException e)
        {
            diff.Add($"{what}: {e.Message}");
            return;
        }
        string name = record.GetProperty("name").GetString()!;
        if (record.TryGetProperty("size", out var sizeElement))
        {
            ulong expected = sizeElement.GetUInt64();
            long actual = TypeLayout.GetSize(til, type);
            if (expandReference && type is ReferenceType && actual < 0)
                actual = -1;
            diff.Check($"{what} size", expected, actual < 0 ? ulong.MaxValue : (ulong)actual);
        }
        if (record.TryGetProperty("decl", out var declElement))
        {
            string expected = Normalize(declElement.GetString()!);
            string actual = SimplifyNames(Normalize(printer.PrintDeclaration(name, type, expandReference)));
            if (expected != actual)
                diff.Add($"{what} decl:\n  expected {expected}\n  actual   {actual}");
        }
    }

    // IDA prints some standard library names shortened by the rules in its cfg/goodname.cfg; the
    // printer prints the stored names. These are the shortenings the samples need.
    private static readonly (string Name, string Short)[] GoodNames =
    [
        ("std::basic_string<char,std::char_traits<char>,std::allocator<char> >", "std::string"),
        ("std::_String_val<char,std::allocator<char> >", "std::_String_val<char>"),
    ];

    private static string SimplifyNames(string text)
    {
        foreach (var (name, shortName) in GoodNames)
            text = text.Replace(name, shortName, StringComparison.Ordinal);
        return text;
    }

    private static string Normalize(string text) => Whitespace().Replace(text, " ").Trim();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();
}
