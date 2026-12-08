using IdbParser.Database;

namespace IdbParser.Tests;

/// <summary>Segment attribute edits on np_u; the values are what IDA 9.3 stored for the same calls (ground truth run seg1).</summary>
public class SegmentEditTests
{
    [Test]
    public async Task AttributeEditsMatchIda()
    {
        string output = Path.Combine(Path.GetTempPath(), $"sedit-{Guid.NewGuid():N}.i64");
        try
        {
            using (var idb = IdbFile.Open(Samples.Get("np_u.exe.i64")))
            {
                var segments = idb.Segments;
                segments.SetName(0x140028000, "fothk2");
                segments.SetClass(0x140029000, "MYCLS");
                segments.SetPermissions(0x140037000, 7);
                segments.SetAlignment(0x140037000, 2);
                segments.SetCombination(0x140037000, 1);
                segments.SetColor(0x140037000, 0xC);
                segments.SetDefaultRegister(0x140037000, 1, 0x2B);
                IdbWriter.Write(idb, output);
            }
            using var edited = IdbFile.Open(output);
            var s = edited.Segments;
            await Assert.That(s.TryFind(0x140028000, out var fothk)).IsTrue();
            await Assert.That(s.GetName(fothk)).IsEqualTo("fothk2");
            await Assert.That(s.TryFind(0x140029000, out var rdata)).IsTrue();
            await Assert.That(rdata.ClassId).IsEqualTo(12UL);
            await Assert.That(s.GetClass(rdata)).IsEqualTo("MYCLS");
            await Assert.That(s.TryFind(0x140037000, out var pdata)).IsTrue();
            await Assert.That((pdata.Permissions, pdata.Align, pdata.Combination, pdata.Color)).IsEqualTo((7u, 2u, 1u, 0xCu));
            await Assert.That(pdata.DefaultRegisters[1]).IsEqualTo(0x2CUL);
            await Assert.That(GetRawHex(s, 0x140037000)).IsEqualTo("FF4003700001A00000070005000000100201070203050000002C00000005000000000000000000000000000000000000000000000000000D");
        }
        finally
        {
            File.Delete(output);
        }
    }

    private static string GetRawHex(SegmentTable segments, ulong start) =>
        segments.TryGetRaw(start, out var raw) ? Convert.ToHexString(raw) : "";

    [Test]
    public async Task SharedNameIsRefused()
    {
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        await Assert.That(() => idb.Segments.SetName(0x140029000, "x")).Throws<NotSupportedException>();
        await Assert.That(() => idb.Segments.SetPermissions(0x140029001, 7)).Throws<InvalidOperationException>();
        await Assert.That(idb.HasEdits(SectionKind.Id0)).IsFalse();
    }
}
