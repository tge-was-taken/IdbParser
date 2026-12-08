using IdbParser.Id0;

namespace IdbParser.Tests;

public class HeaderTests
{
    [Test]
    [Arguments(Samples.CtData, IdbMagic.Ida2, HeaderVersion.V910, SectionCompression.None)]
    [Arguments(Samples.NotepadZstd, IdbMagic.Ida2, HeaderVersion.V910, SectionCompression.Zstd)]
    [Arguments("np_u.exe.i64", IdbMagic.Ida2, HeaderVersion.V910, SectionCompression.None)]
    [Arguments("Devil4.elf.i64", IdbMagic.Ida2, HeaderVersion.V6, SectionCompression.None)]
    [Arguments("default.exe.idb", IdbMagic.Ida1, HeaderVersion.V6, SectionCompression.None)]
    [Arguments("kernel32-v5.0.idb", IdbMagic.Ida1, HeaderVersion.V1, SectionCompression.Zlib)]
    [Arguments("kernel32-v6.3.i64", IdbMagic.Ida2, HeaderVersion.V4, SectionCompression.Zlib)]
    [Arguments("kernel32-v6.4.idb", IdbMagic.Ida1, HeaderVersion.V5, SectionCompression.Zlib)]
    [Arguments("kernel32-v6.5.i64", IdbMagic.Ida2, HeaderVersion.V6, SectionCompression.Zlib)]
    [Arguments("kernel32-v6.6-migr-v9.1.i64", IdbMagic.Ida2, HeaderVersion.V910, SectionCompression.Zstd)]
    public async Task ParsesHeader(string name, IdbMagic magic, HeaderVersion version, SectionCompression id0Compression)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        await Assert.That(idb.Header.Magic).IsEqualTo(magic);
        await Assert.That(idb.Header.Version).IsEqualTo(version);
        await Assert.That(idb.Header.WordSize).IsEqualTo(magic == IdbMagic.Ida2 ? 8 : 4);
        await Assert.That(idb.Header.GetSection(SectionKind.Id0).Compression).IsEqualTo(id0Compression);
        await Assert.That(idb.Header.GetSection(SectionKind.Id0).IsPresent).IsTrue();
        await Assert.That(idb.Header.GetSection(SectionKind.Seg).IsPresent).IsFalse();
    }

    [Test]
    public async Task ReadsSnapshotHeader()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.M507Snapshot));
        await Assert.That(idb.Header.SnapshotCount).IsEqualTo(1);
        await Assert.That(idb.Header.StreamOffset).IsEqualTo(0xF5);
        await Assert.That(idb.Header.Description).StartsWith("Automatic database snapshot");
    }

    [Test]
    public async Task ReadsV6SnapshotHeader()
    {
        using var idb = IdbFile.Open(Samples.Get("Devil4.elf_20220611151133.i64"));
        await Assert.That(idb.Header.SnapshotCount).IsGreaterThan(0);
        await Assert.That(idb.Header.Description).StartsWith("Automatic database snapshot");
    }

    [Test]
    public async Task V910SectionsStartWithTheirMagic()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        await Assert.That(StartsWith(idb, SectionKind.Til, "IDATIL"u8.ToArray())).IsTrue();
        await Assert.That(StartsWith(idb, SectionKind.Id2, [(byte)'I', (byte)'D', (byte)'A', (byte)'S', 0x1D, 0xA5, 0x55, 0x55, 0])).IsTrue();
        await Assert.That(StartsWith(idb, SectionKind.Id1, "VA*\0"u8.ToArray())).IsTrue();
    }

    [Test]
    public async Task RejectsNonDatabase()
    {
        string path = Path.GetTempFileName();
        try
        {
            await File.WriteAllBytesAsync(path, new byte[256]);
            await Assert.That(() => IdbFile.Open(path)).Throws<InvalidDataException>();
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Test]
    public async Task MissingSectionIsNull()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        await Assert.That(idb.GetSection(SectionKind.Seg)).IsNull();
        await Assert.That(idb.Id0.Version).IsEqualTo(BTreeVersion.V20);
    }

    private static bool StartsWith(IdbFile idb, SectionKind kind, byte[] magic)
    {
        var section = idb.GetSection(kind);
        return section is not null && section.GetSpan(0, magic.Length).SequenceEqual(magic);
    }
}
