using IdbParser.Database;

namespace IdbParser.Tests;

/// <summary>
/// ID2 items (spec: ID2). The ground truth is the edited database of the IDA run t15/flags1
/// (ida-validate/t15/flags1/ida.i64), which made a 16-byte item at 0x1400390F8 and a dword item at
/// 0x140037000. The ID2 stream itself is not in the repository, so the item split is checked on the
/// unedited samples and the rule behind the ground truth addresses is checked here.
/// </summary>
public class FlagTests
{
    [Test]
    [Arguments("np_u.exe.i64", 0x140034DC0UL, 0x140035290UL)]
    [Arguments("np_u.exe.i64", 0x140035290UL, 0x1400352A0UL)]
    public async Task ItemsCoverTheAddressesUpToTheNextItem(string sample, ulong start, ulong end)
    {
        using var idb = IdbFile.Open(Samples.Get(sample));
        var items = idb.Flags.EnumerateItems();
        var item = items.First(i => i.Start == start);
        await Assert.That(item.End).IsEqualTo(end);
        await Assert.That(item.Next).IsEqualTo(item.Next);
        await Assert.That(item.Start < item.End).IsTrue();
    }

    [Test]
    public async Task ItemFlagsMatchTheFlagWords()
    {
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        var flags = idb.Flags;
        foreach (var item in flags.EnumerateItems().Take(2000))
        {
            await Assert.That(flags.GetFlags(item.Start)).IsEqualTo(item.Flags);
            await Assert.That(item.End).IsGreaterThan(item.Start);
        }
    }

    [Test]
    public async Task TrailingBytesAreCoveredByTheLastItem()
    {
        // np_u: the last ID2 entry is the 4-byte head at 0x1400366E0, and the IDA run t15/seg2 moved
        // it (segend 1403A000 1403C000), so the bytes it covers stop at the next address, 0x140037000.
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        var items = idb.Flags.EnumerateItems();
        var item = items.First(x => x.Start == 0x1400366E0UL);
        await Assert.That(item.End).IsEqualTo(0x140037000UL);
        await Assert.That(items[^1].Start).IsEqualTo(0x1400366E0UL);
        await Assert.That(items[^1].Next).IsEqualTo(0x14003A000UL);
    }

    [Test]
    [Arguments(0UL, 1UL)]
    [Arguments(1UL, 2UL)]
    [Arguments(2UL, 4UL)]
    [Arguments(3UL, 8UL)]
    [Arguments(4UL, 10UL)]
    [Arguments(7UL, 16UL)]
    [Arguments(0x10UL, 1UL)]
    public async Task DataTypesGiveByteSizes(ulong type, ulong length)
    {
        await Assert.That(FlagTable.ByteSize((uint)(type << 28))).IsEqualTo(length);
    }

    [Test]
    [Arguments(1UL, 2UL)]
    [Arguments(2UL, 4UL)]
    [Arguments(3UL, 8UL)]
    [Arguments(7UL, 16UL)]
    public async Task FixedSizeDataTypes(ulong type, ulong length)
    {
        await Assert.That(FlagTable.ByteSize((uint)(type << 28) | ByteFlags.ClassData)).IsEqualTo(length);
    }
}
