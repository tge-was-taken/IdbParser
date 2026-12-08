using IdbParser.Database;

namespace IdbParser.Tests;

/// <summary>Item edits on np_u; expected words are what IDA 9.3 stored for the same calls (ground truth run tails1).</summary>
public class ItemEditTests
{
    [Test]
    public async Task CreatedDataMatchesIda()
    {
        string output = Path.Combine(Path.GetTempPath(), $"iedit-{Guid.NewGuid():N}.i64");
        try
        {
            using (var idb = IdbFile.Open(Samples.Get("np_u.exe.i64")))
            {
                idb.Items.Undefine(0x1400390F0, 0xF10);
                idb.Items.CreateData(0x140039100, 0x10, DataType.Byte);
                idb.Items.CreateData(0x140039121, 0x10, DataType.Byte);
                idb.Items.CreateData(0x1400391E0, 0xC, DataType.Dword);
                idb.Items.SetOperandType(0x140001000, 0, OperandType.Hex);
                idb.Items.SetOperandType(0x140001000, 1, OperandType.Decimal);
                IdbWriter.Write(idb, output);
            }
            using var edited = IdbFile.Open(output);
            var flags = edited.Flags;
            await Assert.That(flags.GetFlags(0x1400390F0)).IsEqualTo(0x00004100u);
            await Assert.That(flags.GetFlags(0x140039100)).IsEqualTo(0x00000500u);
            await Assert.That(flags.GetFlags(0x1400391E0)).IsEqualTo(0x20000500u);
            await Assert.That(flags.GetFlags(0x140001000)).IsEqualTo(0x0210B5CCu);
            await Assert.That(Hex(GetTailValues(flags, 0x140039100, 0x10))).IsEqualTo("1 D 3 B 5 9 7 7 9 5 B 3 D 1 F");
            await Assert.That(Hex(GetTailValues(flags, 0x140039121, 0x10))).IsEqualTo("E 2 C 4 A 6 8 8 6 A 4 C 2 E 1");
            await Assert.That(Hex(GetTailValues(flags, 0x1400391E0, 0xC))).IsEqualTo("1 6 3 4 5 2 7 4 9 2 B");
            await Assert.That(flags.GetFlags(0x140039110)).IsEqualTo(0x00000100u);
        }
        finally
        {
            File.Delete(output);
        }
    }

    [Test]
    public async Task TailValuesFollowIdaRule()
    {
        // From IDA runs tails1 (zero bytes) and items3 (bytes of np_u 0x14002E849 and 0x14002E87A).
        await Assert.That(Tails(0x140039210, new byte[24], 8)).IsEqualTo("1 E 3 C 5 A 7 8 9 6 B 4 D 2 F 8 11 6 13 4 15 2 17");
        await Assert.That(Tails(0x1400391D1, new byte[8], 2)).IsEqualTo("5 2 3 4 1 6 1");
        byte[] mixed = [0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0x42, 0, 0, 0x50, 0x61, 0x67, 0x65];
        await Assert.That(Tails(0x14002E849, mixed, 1)).IsEqualTo("5 2 3 4 1 6 2 8 1 A 1 C 1 E 1");
        byte[] dwords = [0x75, 0x6D, 0x62, 0x65, 0x72, 0, 0x0A, 0x48, 0x61, 0x73, 0x48, 0x65];
        await Assert.That(Tails(0x14002E87A, dwords, 4)).IsEqualTo("1 2 3 4 5 2 7 4 9 2 B");
    }

    private static string Tails(ulong head, byte[] bytes, int elementSize)
    {
        uint[] words = [.. bytes.Select(b => b | ByteFlags.HasValue)];
        return Hex(ItemTable.GetTailValues(head, words, elementSize)[1..]);
    }

    [Test]
    public async Task EditsWithDependentsAreRefused()
    {
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        var items = idb.Items;
        await Assert.That(() => items.Undefine(0x14000100B)).Throws<InvalidOperationException>();
        await Assert.That(() => items.Undefine(0x14002A478)).Throws<NotSupportedException>();
        await Assert.That(() => items.CreateData(0x14002E809, 6, DataType.Word)).Throws<InvalidOperationException>();
        await Assert.That(() => items.CreateData(0x140034DC0, 4, DataType.Byte)).Throws<NotSupportedException>();
        await Assert.That(() => items.CreateData(0x140039100, 3, DataType.Word)).Throws<ArgumentException>();
        await Assert.That(() => items.SetOperandType(0x140001000, 0, OperandType.Offset)).Throws<NotSupportedException>();
        await Assert.That(() => items.SetOperandType(0x14000101C, 0, OperandType.Hex)).Throws<NotSupportedException>();
        await Assert.That(idb.HasEdits(SectionKind.Id1)).IsFalse();
        await Assert.That(idb.HasEdits(SectionKind.Id0)).IsFalse();
    }

    private static string Hex(uint[] values) => string.Join(' ', values.Select(v => v.ToString("X")));

    private static uint[] GetTailValues(FlagTable flags, ulong head, ulong size) =>
        [.. Enumerable.Range(1, (int)size - 1).Select(k => flags.GetFlags(head + (ulong)k) >> 20)];
}
