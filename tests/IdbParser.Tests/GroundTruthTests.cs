using System.Text.Json;
using IdbParser.Database;

namespace IdbParser.Tests;

/// <summary>Compares the database model with what IDA 9.3 reports (scripts/groundtruth).</summary>
public class GroundTruthTests
{
    private const ulong BadAddress = ulong.MaxValue;

    [Test]
    [Arguments("np_u")]
    [Arguments("ctdata")]
    [Arguments("m507dll")]
    [Arguments("gta3")]
    [Arguments("Devil4")]
    [Arguments("kernel32-v5.0")]
    [Arguments("kernel32-v6.3")]
    [Arguments("kernel32-v7.5")]
    public async Task InfoMatches(string sample)
    {
        var truth = GroundTruth.Load(sample);
        using var idb = IdbFile.Open(truth.DatabasePath);
        using var json = truth.Read("info");
        var e = json.RootElement;
        var info = idb.Info;
        var diff = new Diff();
        diff.Check("processor", e.GetProperty("procname").GetString(), info.Processor);
        diff.Check("bitness", e.GetProperty("app_bitness").GetInt32(), info.AppBitness);
        diff.Check("md5", e.GetProperty("input_md5").GetString(), Hex(info.InputMd5));
        if (info.InputSha256 is not null)
            diff.Check("sha256", e.GetProperty("input_sha256").GetString(), Hex(info.InputSha256));
        if (info.ImageBase is ulong imageBase)
            diff.Check("image base", e.GetProperty("imagebase").GetUInt64(), imageBase);
        if (info.InputFileSize is ulong size)
            diff.Check("input size", e.GetProperty("input_size").GetUInt64(), size);
        if (info.InputCrc32 is uint crc && !truth.IsUpgraded)
            diff.Check("input crc32", e.GetProperty("input_crc32").GetUInt32(), crc);
        if (info.MinEa is ulong minEa)
        {
            diff.Check("min ea", e.GetProperty("min_ea").GetUInt64(), minEa);
            diff.Check("max ea", e.GetProperty("max_ea").GetUInt64(), info.MaxEa!.Value);
            diff.Check("start ea", e.GetProperty("start_ea").GetUInt64(), Widen(info.StartEa!.Value, idb));
            diff.Check("main ea", e.GetProperty("main").GetUInt64(), Widen(info.MainEa!.Value, idb));
        }
        else
        {
            diff.Check("packed idainfo", truth.IsUpgraded && info.InfoVersion < 700, true);
        }
        await Assert.That(diff.Count).IsEqualTo(0).Because(diff.ToString());
    }

    [Test]
    [Arguments("np_u")]
    [Arguments("ctdata")]
    [Arguments("m507dll")]
    [Arguments("gta3")]
    [Arguments("Devil4")]
    [Arguments("kernel32-v5.0")]
    [Arguments("kernel32-v6.3")]
    [Arguments("kernel32-v7.5")]
    [Arguments("func_comment")]
    public async Task SegmentsMatch(string sample)
    {
        var truth = GroundTruth.Load(sample);
        using var idb = IdbFile.Open(truth.DatabasePath);
        using var json = truth.Read("segments");
        var segments = idb.Segments;
        var actual = new List<Segment>();
        foreach (var s in segments)
            actual.Add(s);
        var diff = new Diff();
        diff.Check("count", json.RootElement.GetArrayLength(), actual.Count);
        int i = 0;
        foreach (var e in json.RootElement.EnumerateArray())
        {
            if (i >= actual.Count)
                break;
            var s = actual[i++];
            string at = $"segment {s.Start:X}";
            diff.Check(at + " start", e.GetProperty("start").GetUInt64(), s.Start);
            diff.Check(at + " end", e.GetProperty("end").GetUInt64(), s.End);
            diff.Check(at + " name", e.GetProperty("name").GetString(), segments.GetName(s));
            diff.Check(at + " class", e.GetProperty("class").GetString(), segments.GetClass(s));
            diff.Check(at + " perm", e.GetProperty("perm").GetUInt32(), s.Permissions);
            diff.Check(at + " bitness", e.GetProperty("bitness").GetUInt32(), s.Bitness);
            diff.Check(at + " type", e.GetProperty("type").GetUInt32(), s.Type);
            diff.Check(at + " align", e.GetProperty("align").GetUInt32(), s.Align);
            diff.Check(at + " comb", e.GetProperty("comb").GetUInt32(), s.Combination);
            diff.Check(at + " sel", e.GetProperty("sel").GetUInt64(), Widen(s.Selector, idb));
        }
        await Assert.That(diff.Count).IsEqualTo(0).Because(diff.ToString());
    }

    [Test]
    [Arguments("np_u")]
    [Arguments("ctdata")]
    [Arguments("m507dll")]
    [Arguments("gta3")]
    [Arguments("Devil4")]
    [Arguments("kernel32-v5.0")]
    [Arguments("kernel32-v6.3")]
    [Arguments("kernel32-v7.5")]
    [Arguments("func_comment")]
    public async Task FunctionsMatch(string sample)
    {
        var truth = GroundTruth.Load(sample);
        using var idb = IdbFile.Open(truth.DatabasePath);
        using var json = truth.Read("functions");
        var functions = idb.Functions;
        var tails = new Dictionary<ulong, List<(ulong, ulong)>>();
        var entries = new Dictionary<ulong, FunctionChunk>();
        foreach (var c in functions.EnumerateChunks())
        {
            if (!c.IsTail)
            {
                entries[c.Start] = c;
                continue;
            }
            if (!tails.TryGetValue(c.Owner, out var list))
                tails[c.Owner] = list = [];
            list.Add((c.Start, c.End));
        }
        var diff = new Diff();
        diff.Check("count", json.RootElement.GetArrayLength(), entries.Count);
        foreach (var e in json.RootElement.EnumerateArray())
        {
            ulong start = e.GetProperty("start").GetUInt64();
            if (!entries.TryGetValue(start, out var f))
            {
                diff.Add($"missing function {start:X}");
                continue;
            }
            string at = $"function {start:X}";
            diff.Check(at + " end", e.GetProperty("end").GetUInt64(), f.End);
            if (!truth.IsUpgraded)
            {
                diff.Check(at + " flags", e.GetProperty("flags").GetUInt64(), (ulong)f.Flags);
                diff.Check(at + " frsize", e.GetProperty("frsize").GetUInt64(), f.FrameSize);
                diff.Check(at + " frregs", e.GetProperty("frregs").GetUInt32(), (uint)f.SavedRegsSize);
                diff.Check(at + " argsize", e.GetProperty("argsize").GetUInt64(), f.ArgsSize);
            }
            var expectedTails = e.GetProperty("tails").EnumerateArray().Select(t => (t[0].GetUInt64(), t[1].GetUInt64())).ToList();
            var actualTails = tails.TryGetValue(start, out var l) ? l.Order().ToList() : [];
            diff.Check(at + " tails", string.Join(",", expectedTails), string.Join(",", actualTails));
            diff.Check(at + " comment", NullIfEmpty(e.GetProperty("cmt").GetString()), functions.GetComment(start, repeatable: false));
            diff.Check(at + " repeatable comment", NullIfEmpty(e.GetProperty("rcmt").GetString()), functions.GetComment(start, repeatable: true));
        }
        await Assert.That(diff.Count).IsEqualTo(0).Because(diff.ToString());
    }

    [Test]
    [Arguments("np_u")]
    [Arguments("ctdata")]
    [Arguments("m507dll")]
    [Arguments("gta3")]
    [Arguments("Devil4")]
    [Arguments("kernel32-v5.0")]
    [Arguments("kernel32-v6.3")]
    [Arguments("kernel32-v7.5")]
    public async Task NamesMatch(string sample)
    {
        var truth = GroundTruth.Load(sample);
        using var idb = IdbFile.Open(truth.DatabasePath);
        using var json = truth.Read("names");
        var actual = new Dictionary<ulong, string>();
        foreach (var n in idb.Names)
            actual[n.Address] = n.GetName();
        var diff = new Diff();
        foreach (var e in json.RootElement.EnumerateArray())
        {
            ulong ea = e[0].GetUInt64();
            string name = e[1].GetString()!;
            if (!actual.Remove(ea, out var got))
                diff.Add($"missing name {ea:X} {name}");
            else
                diff.Check($"name {ea:X}", name, got);
            if (!truth.IsUpgraded && !(idb.Names.TryGetAddress(name, out ulong back) && back == ea))
                diff.Add($"name lookup {name} -> {ea:X} failed");
        }
        if (!truth.IsUpgraded)
        {
            foreach (var (ea, name) in actual)
                diff.Add($"extra name {ea:X} {name}");
        }
        await Assert.That(diff.Count).IsEqualTo(0).Because(diff.ToString());
    }

    [Test]
    [Arguments("np_u")]
    [Arguments("ctdata")]
    [Arguments("m507dll")]
    [Arguments("gta3")]
    [Arguments("Devil4")]
    [Arguments("kernel32-v5.0")]
    [Arguments("kernel32-v6.3")]
    [Arguments("kernel32-v7.5")]
    [Arguments("func_comment")]
    [Arguments("small-antpost")]
    public async Task CommentsMatch(string sample)
    {
        var truth = GroundTruth.Load(sample);
        using var idb = IdbFile.Open(truth.DatabasePath);
        using var json = truth.Read("comments");
        var regular = new Dictionary<ulong, string>();
        var repeatable = new Dictionary<ulong, string>();
        var anterior = new Dictionary<ulong, List<string>>();
        var posterior = new Dictionary<ulong, List<string>>();
        foreach (var c in idb.Comments)
        {
            switch (c.Kind)
            {
                case CommentKind.Regular:
                    regular[c.Address] = c.GetText();
                    break;
                case CommentKind.Repeatable:
                    repeatable[c.Address] = c.GetText();
                    break;
                default:
                    var map = c.Kind == CommentKind.Anterior ? anterior : posterior;
                    if (!map.TryGetValue(c.Address, out var lines))
                        map[c.Address] = lines = [];
                    if (lines.Count == c.Line)
                        lines.Add(c.GetText());
                    break;
            }
        }
        var diff = new Diff();
        foreach (var e in json.RootElement.EnumerateArray())
        {
            ulong ea = e.GetProperty("ea").GetUInt64();
            string at = $"comment {ea:X}";
            diff.Check(at + " regular", NullIfEmpty(e.GetProperty("cmt").GetString()), regular.GetValueOrDefault(ea));
            diff.Check(at + " repeatable", NullIfEmpty(e.GetProperty("rcmt").GetString()), repeatable.GetValueOrDefault(ea));
            diff.Check(at + " regular lookup", NullIfEmpty(e.GetProperty("cmt").GetString()), idb.Comments.GetComment(ea, repeatable: false));
            if (truth.IsUpgraded && ea == 0)
                continue;
            diff.Check(at + " anterior", Join(e.GetProperty("pre")), string.Join("|", anterior.GetValueOrDefault(ea) ?? []));
            diff.Check(at + " posterior", Join(e.GetProperty("post")), string.Join("|", posterior.GetValueOrDefault(ea) ?? []));
            diff.Check(at + " anterior lookup", Join(e.GetProperty("pre")), string.Join("|", idb.Comments.GetExtraLines(ea, posterior: false)));
        }
        await Assert.That(diff.Count).IsEqualTo(0).Because(diff.ToString());
    }

    [Test]
    [Arguments("np_u")]
    [Arguments("ctdata")]
    [Arguments("m507dll")]
    [Arguments("gta3")]
    [Arguments("Devil4")]
    [Arguments("kernel32-v5.0")]
    [Arguments("kernel32-v6.3")]
    [Arguments("kernel32-v7.5")]
    public async Task FlagsMatch(string sample)
    {
        var truth = GroundTruth.Load(sample);
        using var idb = IdbFile.Open(truth.DatabasePath);
        using var json = truth.Read("flags");
        var flags = idb.Flags;
        var diff = new Diff();
        foreach (var e in json.RootElement.GetProperty("samples").EnumerateArray())
        {
            ulong ea = e[0].GetUInt64();
            uint expected = e[1].GetUInt32();
            flags.TryGetFlags(ea, out uint actual);
            diff.Check($"flags {ea:X}", expected, actual);
        }
        if (!truth.IsUpgraded)
        {
            var word = new byte[4];
            foreach (var e in json.RootElement.GetProperty("segments").EnumerateArray())
            {
                ulong start = e.GetProperty("start").GetUInt64();
                ulong end = e.GetProperty("end").GetUInt64();
                var crc = new System.IO.Hashing.Crc32();
                for (ulong ea = start; ea < end; ea++)
                {
                    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(word, flags.GetFlags(ea));
                    crc.Append(word);
                }
                diff.Check($"flags crc {start:X}", e.GetProperty("crc32").GetUInt32(), crc.GetCurrentHashAsUInt32());
            }
        }
        await Assert.That(diff.Count).IsEqualTo(0).Because(diff.ToString());
    }

    [Test]
    [Arguments("np_u")]
    [Arguments("ctdata")]
    [Arguments("m507dll")]
    [Arguments("gta3")]
    [Arguments("Devil4")]
    [Arguments("kernel32-v5.0")]
    [Arguments("kernel32-v6.3")]
    [Arguments("kernel32-v7.5")]
    public async Task EntryPointsMatch(string sample)
    {
        var truth = GroundTruth.Load(sample);
        using var idb = IdbFile.Open(truth.DatabasePath);
        using var json = truth.Read("entries");
        var actual = new Dictionary<ulong, (ulong Address, string Name, string? Forwarder)>();
        foreach (var e in idb.EntryPoints)
            actual[e.Ordinal] = (e.Address, e.GetName(), e.GetForwarder());
        var diff = new Diff();
        diff.Check("count", json.RootElement.GetArrayLength(), actual.Count);
        foreach (var e in json.RootElement.EnumerateArray())
        {
            ulong ordinal = Widen(e.GetProperty("ordinal").GetUInt64(), idb);
            if (!actual.TryGetValue(ordinal, out var got))
            {
                diff.Add($"missing entry {ordinal:X}");
                continue;
            }
            diff.Check($"entry {ordinal:X} address", e.GetProperty("ea").GetUInt64(), got.Address);
            diff.Check($"entry {ordinal:X} name", e.GetProperty("name").GetString(), got.Name);
            diff.Check($"entry {ordinal:X} forwarder", NullIfEmpty(e.GetProperty("forwarder").GetString()), got.Forwarder);
        }
        await Assert.That(diff.Count).IsEqualTo(0).Because(diff.ToString());
    }

    [Test]
    [Arguments("np_u")]
    [Arguments("ctdata")]
    [Arguments("m507dll")]
    [Arguments("kernel32-v5.0")]
    [Arguments("kernel32-v6.3")]
    [Arguments("kernel32-v7.5")]
    public async Task ImportsMatch(string sample)
    {
        var truth = GroundTruth.Load(sample);
        using var idb = IdbFile.Open(truth.DatabasePath);
        using var json = truth.Read("imports");
        var imports = idb.Imports;
        var actual = new Dictionary<string, HashSet<string>>();
        foreach (var module in imports)
        {
            var items = new HashSet<string>();
            foreach (var item in imports.EnumerateItems(module.Node))
                items.Add(item.Ordinal != 0 ? $"{item.Address:X} #{item.Ordinal}" : $"{item.Address:X} {item.GetName()}");
            actual[module.GetName()] = items;
        }
        var diff = new Diff();
        diff.Check("module count", json.RootElement.GetArrayLength(), actual.Count);
        foreach (var m in json.RootElement.EnumerateArray())
        {
            string name = m.GetProperty("module").GetString()!;
            if (!actual.TryGetValue(name, out var items))
            {
                diff.Add($"missing module {name}");
                continue;
            }
            var expected = new HashSet<string>();
            foreach (var i in m.GetProperty("items").EnumerateArray())
            {
                ulong ordinal = i[2].GetUInt64();
                expected.Add(ordinal != 0 ? $"{i[0].GetUInt64():X} #{ordinal}" : $"{i[0].GetUInt64():X} {i[1].GetString()}");
            }
            diff.Check($"module {name}", string.Join(",", expected.Order()), string.Join(",", items.Order()));
        }
        await Assert.That(diff.Count).IsEqualTo(0).Because(diff.ToString());
    }

    // IDA reports BADADDR and selectors as 64-bit values even for 32-bit databases.
    private static ulong Widen(ulong value, IdbFile idb) =>
        idb.Header.WordSize == 4 && value == uint.MaxValue ? BadAddress : value;

    private static string? Hex(byte[]? bytes) => bytes is null ? null : Convert.ToHexStringLower(bytes);

    private static string? NullIfEmpty(string? s) => string.IsNullOrEmpty(s) ? null : s;

    private static string Join(JsonElement lines) => string.Join("|", lines.EnumerateArray().Select(l => l.GetString()));
}
