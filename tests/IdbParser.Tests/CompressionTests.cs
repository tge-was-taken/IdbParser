namespace IdbParser.Tests;

public class CompressionTests
{
    [Test]
    public async Task ZstdSectionsMatchUncompressedDatabase()
    {
        using var compressed = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        using var plain = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        foreach (var kind in Enum.GetValues<SectionKind>())
        {
            var a = compressed.GetSection(kind);
            var b = plain.GetSection(kind);
            await Assert.That(a is null).IsEqualTo(b is null);
            if (a is null || b is null)
                continue;
            // Paths inside the databases differ (np_z vs np_u), so compare sizes for ID0 and bytes elsewhere.
            await Assert.That(a.Length).IsEqualTo(b.Length);
            if (kind != SectionKind.Id0)
                await Assert.That(a.AsSpan().SequenceEqual(b.AsSpan())).IsTrue();
        }
    }

    [Test]
    public async Task ZstdSectionsHaveHeaderSizes()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        foreach (var info in idb.Header.Sections.ToArray())
        {
            if (!info.IsPresent)
                continue;
            await Assert.That(idb.GetSection(info.Kind)!.Length).IsEqualTo(info.Length);
        }
    }

    [Test]
    [Arguments(Samples.NotepadZstd)]
    [Arguments("kernel32-v6.6-migr-v9.1.i64")]
    [Arguments("kernel32-v6.5.i64")]
    [Arguments("kernel32-v5.0.idb")]
    public async Task SpillToTempFileGivesSameBytes(string name)
    {
        string path = Samples.Get(name);
        using var inMemory = IdbFile.Open(path, new IdbOpenOptions { InMemoryLimit = long.MaxValue });
        using var spilled = IdbFile.Open(path, new IdbOpenOptions { InMemoryLimit = 64 * 1024 });
        foreach (var kind in Enum.GetValues<SectionKind>())
        {
            var a = inMemory.GetSection(kind);
            var b = spilled.GetSection(kind);
            await Assert.That(a is null).IsEqualTo(b is null);
            if (a is null || b is null)
                continue;
            await Assert.That(b.Length).IsEqualTo(a.Length);
            await Assert.That(SameBytes(a, b)).IsTrue();
        }
    }

    [Test]
    [Arguments(Samples.NotepadZstd)]
    [Arguments("kernel32-v6.6-migr-v9.1.i64")]
    public async Task SectionsLoadInAnyOrder(string name)
    {
        string path = Samples.Get(name);
        using var forward = IdbFile.Open(path);
        using var backward = IdbFile.Open(path);
        var kinds = Enum.GetValues<SectionKind>();
        foreach (var kind in kinds.Reverse())
            backward.GetSection(kind);
        foreach (var kind in kinds)
        {
            var a = forward.GetSection(kind);
            var b = backward.GetSection(kind);
            await Assert.That(a is null).IsEqualTo(b is null);
            if (a is not null && b is not null)
                await Assert.That(SameBytes(a, b)).IsTrue();
        }
    }

    private static bool SameBytes(Section a, Section b)
    {
        if (a.Length != b.Length)
            return false;
        const int Chunk = 1 << 20;
        for (long offset = 0; offset < a.Length; offset += Chunk)
        {
            int n = (int)Math.Min(Chunk, a.Length - offset);
            if (!a.GetSpan(offset, n).SequenceEqual(b.GetSpan(offset, n)))
                return false;
        }
        return true;
    }
}
