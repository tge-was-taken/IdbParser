using IdbParser.Database;
using IdbParser.Netnodes;

namespace IdbParser.Tests;

/// <summary>
/// Segment create, delete, move and bitness edits on np_u and np_u-seg; expected records are what IDA
/// 9.3 stored for the same calls (ground truth runs ida-validate/t15/s2 e1 to e13).
/// </summary>
public class SegmentStructureTests
{
    private const ulong NewSegment = 0x140040000;
    private const string NewSegmentTail = "000C00050000000001020601030000000000000000010000000000000000000000000000000000000000000000000000";

    // Writes the edited sample and opens the result; the file is unlinked once open.
    private static IdbFile Edit(string sample, Action<IdbFile> edit)
    {
        string output = Path.Combine(Path.GetTempPath(), $"sstruct-{Guid.NewGuid():N}.i64");
        try
        {
            using (var idb = IdbFile.Open(Samples.Get(sample)))
            {
                edit(idb);
                IdbWriter.Write(idb, output);
            }
            return IdbFile.Open(output);
        }
        finally
        {
            File.Delete(output);
        }
    }

    private static string GetRecord(IdbFile idb, ulong start) =>
        idb.Segments.TryGetRaw(start, out var raw) ? Convert.ToHexString(raw) : "";

    private static string GetRegisterRange(IdbFile idb, char tag, ulong start) =>
        idb.Netnodes.TryGetNode("$ srareas", out var node) && node.TryGetSupval(start, out var raw, (NetnodeTag)tag) ? Convert.ToHexString(raw) : "";

    private static string GetRanges(IdbFile idb) =>
        string.Join(" ", idb.Flags.Ranges.ToArray().Select(r => $"{r.Start:X}-{r.End:X}@{r.Offset:X}"));

    [Test]
    public async Task ShrinkEndUndefinesItemsOverTheCut()
    {
        using var idb = Edit("np_u-seg.i64", db => db.Segments.SetEnd(NewSegment, 0x140041000));
        await Assert.That(GetRecord(idb, NewSegment)).IsEqualTo("FF40040000019000" + NewSegmentTail);
        await Assert.That(GetRegisterRange(idb, 'd', NewSegment)).IsEqualTo("FF4004000001900000010003");
        await Assert.That(idb.Flags.GetFlags(0x140040000)).IsEqualTo(0x20000400u);
        await Assert.That(idb.Flags.GetFlags(0x140040FF8)).IsEqualTo(0u);
        await Assert.That(idb.Flags.GetFlags(0x140041800)).IsEqualTo(0u);
        await Assert.That(GetRanges(idb)).IsEqualTo("140000000-140034DC0@2000 140037000-14003A000@D5700 140040000-140042000@E1700");
    }

    [Test]
    public async Task ShrinkOverAlignItemDeletesItsRecord()
    {
        using var idb = Edit("np_u.exe.i64", db => db.Segments.SetEnd(0x140000000, 0x140000800));
        await Assert.That(GetRecord(idb, 0x140000000)).StartsWith("FF400000000188000009000500000054040200020307");
        await Assert.That(GetRegisterRange(idb, 'd', 0x140000000)).IsEqualTo("FF4000000001880000080003");
        await Assert.That(idb.Flags.GetFlags(0x140000340)).IsEqualTo(0x100u);
        await Assert.That(idb.Netnodes.GetNode(0x140000340).TryGetAltval(0x11, out _)).IsFalse();
    }

    [Test]
    public async Task MoveStartRekeysRecordAndRanges()
    {
        using var forward = Edit("np_u-seg.i64", db => db.Segments.SetStart(NewSegment, 0x140040800));
        await Assert.That(GetRecord(forward, NewSegment)).IsEqualTo("");
        await Assert.That(GetRecord(forward, 0x140040800)).IsEqualTo("FF40040800019800" + NewSegmentTail);
        await Assert.That(GetRegisterRange(forward, 'a', NewSegment)).IsEqualTo("");
        await Assert.That(GetRegisterRange(forward, 'd', 0x140040800)).IsEqualTo("FF4004080001980000010003");
        await Assert.That(forward.Flags.GetFlags(0x140040000)).IsEqualTo(0u);

        using var back = Edit("np_u-seg.i64", db => db.Segments.SetStart(NewSegment, 0x14003F000));
        await Assert.That(GetRecord(back, 0x14003F000)).IsEqualTo("FF4003F00001B000" + NewSegmentTail);
        await Assert.That(GetRegisterRange(back, 'd', 0x14003F000)).IsEqualTo("FF4003F00001B00000010003");
        await Assert.That(GetRanges(back)).IsEqualTo("140000000-140034DC0@2000 140037000-14003A000@D5700 14003F000-140042000@E1700");
        await Assert.That(back.Flags.GetFlags(0x140041800)).IsEqualTo(0x30000400u);
    }

    [Test]
    public async Task GrowEndAddsFlagWordsAndMaxEa()
    {
        using var idb = Edit("np_u-seg.i64", db => db.Segments.SetEnd(NewSegment, 0x140043000));
        await Assert.That(GetRecord(idb, NewSegment)).IsEqualTo("FF4004000001B000" + NewSegmentTail);
        await Assert.That(GetRanges(idb)).IsEqualTo("140000000-140034DC0@2000 140037000-14003A000@D5700 140040000-140043000@E1700");
        await Assert.That(idb.Info.MaxEa).IsEqualTo(0x140043000UL);
        await Assert.That(idb.Flags.GetFlags(0x140042FFF)).IsEqualTo(0u);
    }

    [Test]
    public async Task BitnessChangeUndefinesItems()
    {
        using var idb = Edit("np_u-seg.i64", db => db.Segments.SetBitness(NewSegment, 2));
        await Assert.That(GetRecord(idb, NewSegment)).IsEqualTo("FF4004000001A000000C00050000000001020602030000000000000000010000000000000000000000000000000000000000000000000000");
        await Assert.That(idb.Flags.GetFlags(0x140040000)).IsEqualTo(0u);
        await Assert.That(idb.Flags.GetFlags(0x140041800)).IsEqualTo(0u);
    }

    [Test]
    public async Task DeleteFreesUnusedStrings()
    {
        using var last = Edit("np_u-seg.i64", db => db.Segments.Delete(NewSegment));
        await Assert.That(GetRecord(last, NewSegment)).IsEqualTo("");
        await Assert.That(GetRegisterRange(last, 'f', NewSegment)).IsEqualTo("");
        await Assert.That(last.Flags.GetFlags(0x140041800)).IsEqualTo(0u);
        await Assert.That(GetRanges(last)).EndsWith("140040000-140042000@E1700");
        await Assert.That(GetStrings(last)).IsEqualTo(".text CODE fothk .rdata DATA .data .pdata .didat HEADER .idata XTRN");

        // A freed string before the last one stays as an empty slot.
        using var middle = Edit("np_u-seg.i64", db =>
        {
            db.Segments.Add(0x140050000, 0x140051000, "SEGX", "CLSX", 6);
            db.Segments.Delete(NewSegment);
        });
        await Assert.That(GetStrings(middle)).IsEqualTo(".text CODE fothk .rdata DATA .data .pdata .didat HEADER .idata XTRN  SEGX CLSX");
    }

    private static string GetStrings(IdbFile idb)
    {
        idb.Netnodes.TryGetNode("$ segstrings", out var node);
        node.TryGetSupval(0, out var raw);
        var reader = new PackedReader(raw);
        uint first = reader.ReadDd(), end = reader.ReadDd();
        var names = new List<string>();
        for (uint id = first; id < end; id++)
            names.Add(System.Text.Encoding.UTF8.GetString(reader.ReadBytes((int)reader.ReadDd())));
        return string.Join(" ", names);
    }

    [Test]
    public async Task AddMatchesIda()
    {
        using var idb = Edit("np_u.exe.i64", db =>
        {
            db.Segments.Add(0x140040000, 0x140041000, "NEW64", "DATA", 6, 2);
            db.Segments.Add(0x14003A000, 0x14003B000, ".rdata", "CODE", 6);
            db.Segments.Add(0x130000000, 0x130001000, "LOW", "CLSX", 6);
        });
        await Assert.That(GetRecord(idb, 0x140040000)).IsEqualTo("FF40040000019000000C00050000000001020602030000000000000000010000000000000000000000000000000000000000000000000000");
        await Assert.That(GetRecord(idb, 0x14003A000)).IsEqualTo("FF4003A000019000000400020000000001020601020000000000000000010000000000000000000000000000000000000000000000000000");
        await Assert.That(GetRecord(idb, 0x130000000)).IsEqualTo("FF30000000019000000D000E0000000001020601000000000000000000010000000000000000000000000000000000000000000000000000");
        await Assert.That(GetRegisterRange(idb, 'a', 0x140040000)).IsEqualTo("FF4004000001900000000003");
        await Assert.That(GetRegisterRange(idb, 'd', 0x140040000)).IsEqualTo("FF4004000001900000010003");
        await Assert.That(GetRanges(idb)).IsEqualTo("130000000-130001000@2000 140000000-140034DC0@6000 140037000-14003B000@D9700 140040000-140041000@E9700");
        await Assert.That((idb.Info.MinEa, idb.Info.MaxEa)).IsEqualTo(((ulong?)0x130000000, (ulong?)0x140041000));
        await Assert.That(idb.Flags.GetFlags(0x14003A000)).IsEqualTo(0u);
    }

    [Test]
    public async Task EditsWithDependentsAreRefused()
    {
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        var segments = idb.Segments;
        // .pdata entries have xrefs, .rdata has names and xrefs, .data has ID2 flags.
        await Assert.That(() => segments.SetEnd(0x140037000, 0x140038000)).Throws<NotSupportedException>();
        await Assert.That(() => segments.Delete(0x140029000)).Throws<NotSupportedException>();
        await Assert.That(() => segments.SetStart(0x140034000, 0x140034100)).Throws<NotSupportedException>();
        await Assert.That(() => segments.SetEnd(0x140028000, 0x14002A000)).Throws<InvalidOperationException>();
        await Assert.That(() => segments.Add(0x140050000, 0x140051000, "S", "STACK", 6)).Throws<NotSupportedException>();
        await Assert.That(() => segments.Add(0x140039800, 0x140041000, "S", "DATA", 6)).Throws<InvalidOperationException>();
        await Assert.That(idb.HasEdits(SectionKind.Id0)).IsFalse();
        await Assert.That(idb.HasEdits(SectionKind.Id1)).IsFalse();

        segments.Add(0x140050000, 0x140051000, "SA", "CA", 6);
        segments.Delete(0x140050000);
        await Assert.That(GetStrings(idb)).EndsWith("XTRN");
        segments.Add(0x140060000, 0x140061000, "SB", "CB", 6);
        segments.Add(0x140070000, 0x140071000, "SC", "CC", 6);
        segments.Delete(0x140060000);
        await Assert.That(() => segments.Add(0x140080000, 0x140081000, "SD", "CD", 6)).Throws<NotSupportedException>();
    }
}
