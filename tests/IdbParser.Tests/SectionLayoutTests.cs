using IdbParser.Database;

namespace IdbParser.Tests;

/// <summary>ID1, NAM and ID2 headers and lists account for every byte of their sections.</summary>
public class SectionLayoutTests
{
    private const int PageSize = 0x2000;

    public static IEnumerable<string> AllSamples() => Samples.All();

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task Id1PagesCoverSection(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.GetSection(SectionKind.Id1) is not Section id1)
            return;
        var flags = idb.Flags;
        var header = flags.Id1Header;
        await Assert.That((uint)flags.Ranges.Length).IsEqualTo(header.RangeCount);
        long dataEnd = flags.Id1DataEnd;
        await Assert.That((long)header.PageCount * PageSize).IsEqualTo(id1.Length);
        await Assert.That(IsZero(id1, header.Length, PageSize - header.Length)).IsTrue();
        if (header.IsVaStar)
        {
            await Assert.That(IsZero(id1, dataEnd, id1.Length - dataEnd)).IsTrue();
            await Assert.That(header.Version).IsEqualTo(3u);
            await Assert.That(header.Unknown0C).IsEqualTo(0x800u);
        }
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task NamPagesCoverSection(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.GetSection(SectionKind.Nam) is not Section nam)
            return;
        var names = idb.Names;
        var header = names.Header;
        int word = idb.Header.WordSize;
        long dataEnd = header.PageSize + names.Count * word;
        await Assert.That((long)header.PageCount * header.PageSize).IsEqualTo(nam.Length);
        await Assert.That(header.StoredCount).IsEqualTo((ulong)(names.Count * (word == 8 ? 2 : 1)));
        await Assert.That(IsZero(nam, header.Length, header.PageSize - header.Length)).IsTrue();
        await Assert.That(IsZero(nam, dataEnd, nam.Length - dataEnd)).IsTrue();
        await Assert.That(header.NonEmpty).IsEqualTo(header.IsVaStar && names.Count > 0 ? 1u : 0u);
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task Id2DecodesWholeSection(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.GetSection(SectionKind.Id2) is not Section id2 || id2.Length == 0)
            return;
        var layout = idb.Flags.Id2Layout;
        await Assert.That(layout).IsNotNull();
        await Assert.That(layout!.DecodedLength).IsEqualTo(id2.Length);
    }

    private static bool IsZero(Section section, long offset, long length)
    {
        while (length > 0)
        {
            int n = (int)Math.Min(length, 1 << 20);
            if (section.GetSpan(offset, n).ContainsAnyExcept((byte)0))
                return false;
            offset += n;
            length -= n;
        }
        return true;
    }
}
