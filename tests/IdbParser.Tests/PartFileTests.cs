namespace IdbParser.Tests;

public class PartFileTests
{
    private const long MaxRoundTripLength = 40 << 20;

    private static readonly string[] Extensions = [".id0", ".id1", ".nam", ".seg", ".til", ".id2"];

    public static IEnumerable<string> AllSamples() => Samples.All();

    public static IEnumerable<(HeaderVersion, SectionCompression)> PackFormats() =>
    [
        (HeaderVersion.V910, SectionCompression.None),
        (HeaderVersion.V910, SectionCompression.Zstd),
        (HeaderVersion.V6, SectionCompression.None),
        (HeaderVersion.V6, SectionCompression.Zlib),
    ];

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task UnpackWritesDecodedSections(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        using var folder = new TempFolder();
        string[] paths = idb.UnpackTo(folder.Path);
        int present = 0;
        foreach (var kind in Enum.GetValues<SectionKind>())
        {
            var section = idb.GetSection(kind);
            string path = Path.Combine(folder.Path, Path.GetFileNameWithoutExtension(name) + Extensions[(int)kind]);
            await Assert.That(File.Exists(path)).IsEqualTo(section is not null);
            if (section is null)
                continue;
            present++;
            await Assert.That(new FileInfo(path).Length).IsEqualTo(section.Length);
            await Assert.That(IsEqual(path, section)).IsTrue();
        }
        await Assert.That(paths.Length).IsEqualTo(present);
    }

    // Written by IDA 7.7 itself for an unclosed copy of Devil4.elf.i64 (no .id0 kept).
    [Test]
    public async Task UnpackMatchesIdaPartFiles()
    {
        string sample = Samples.Get("Devil4.elf.i64");
        string ida = Path.Combine(Path.GetDirectoryName(sample)!, "unpacked");
        using var idb = IdbFile.Open(sample);
        using var folder = new TempFolder();
        idb.UnpackTo(folder.Path);
        foreach (string extension in new[] { ".id1", ".id2", ".nam", ".til" })
        {
            byte[] expected = File.ReadAllBytes(Path.Combine(ida, "Devil4.elf" + extension));
            byte[] actual = File.ReadAllBytes(Path.Combine(folder.Path, "Devil4.elf" + extension));
            await Assert.That(actual.AsSpan().SequenceEqual(expected)).IsTrue();
        }
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task PackRoundTrips(string name)
    {
        string sample = Samples.Get(name);
        if (new FileInfo(sample).Length > MaxRoundTripLength)
            Skip.Test("large sample");
        using var parts = new TempFolder();
        using (var idb = IdbFile.Open(sample))
            idb.UnpackTo(parts.Path);
        foreach (var (version, compression) in PackFormats())
        {
            using var output = new TempFolder();
            string packed = Path.Combine(output.Path, Path.GetFileName(name));
            IdbFile.Pack(parts.Path, packed, new IdbPackOptions { Version = version, Compression = compression });
            using var idb = IdbFile.Open(packed);
            await Assert.That(idb.Header.Version).IsEqualTo(version);
            await Assert.That(idb.Header.Unknown16).IsEqualTo(2u);
            await Assert.That(idb.VerifyChecksums().All(r => r.Status == ChecksumStatus.Match)).IsTrue();
            string[] again = idb.UnpackTo(Path.Combine(output.Path, "parts"));
            foreach (string path in again)
            {
                string original = Path.Combine(parts.Path, Path.GetFileNameWithoutExtension(name) + Path.GetExtension(path));
                await Assert.That(File.ReadAllBytes(path).AsSpan().SequenceEqual(File.ReadAllBytes(original))).IsTrue();
            }
            await Assert.That(again.Length).IsEqualTo(Directory.GetFiles(parts.Path).Length);
        }
    }

    // IDA 9.3 `idat -P` on np_u's part files writes the input back except 0x16 = 2 and a zero opaque value.
    [Test]
    public async Task PackMatchesIdaHeader()
    {
        string sample = Samples.Get("np_u.exe.i64");
        using var parts = new TempFolder();
        using (var idb = IdbFile.Open(sample))
            idb.UnpackTo(parts.Path);
        string packed = Path.Combine(parts.Path, "np_u.exe.i64");
        IdbFile.Pack(parts.Path, packed);
        byte[] expected = File.ReadAllBytes(sample);
        expected.AsSpan(0x16, 4).Clear();
        expected[0x16] = 2;
        expected.AsSpan(0x5D, 16).Clear();
        await Assert.That(File.ReadAllBytes(packed).AsSpan().SequenceEqual(expected)).IsTrue();
    }

    [Test]
    public async Task AsyncMatchesSync()
    {
        string sample = Samples.Get(Samples.CtData);
        using var folder = new TempFolder();
        string sync = Path.Combine(folder.Path, "sync");
        string async = Path.Combine(folder.Path, "async");
        using (var idb = IdbFile.Open(sample))
        {
            idb.UnpackTo(sync);
            await idb.UnpackToAsync(async);
        }
        var options = new IdbPackOptions { Version = HeaderVersion.V6, Compression = SectionCompression.Zlib };
        IdbFile.Pack(sync, Path.Combine(folder.Path, "sync.i64"), options);
        await IdbFile.PackAsync(async, Path.Combine(folder.Path, "async.i64"), options);
        foreach (string path in Directory.GetFiles(sync))
            await Assert.That(File.ReadAllBytes(path).AsSpan().SequenceEqual(File.ReadAllBytes(Path.Combine(async, Path.GetFileName(path))))).IsTrue();
        byte[] a = File.ReadAllBytes(Path.Combine(folder.Path, "sync.i64"));
        byte[] b = File.ReadAllBytes(Path.Combine(folder.Path, "async.i64"));
        await Assert.That(a.AsSpan().SequenceEqual(b)).IsTrue();
    }

    [Test]
    public async Task Refusals()
    {
        string sample = Samples.Get(Samples.CtData);
        using var folder = new TempFolder();
        using var idb = IdbFile.Open(sample);
        await Assert.That(() => IdbFile.Pack(folder.Path, Path.Combine(folder.Path, "x.i64"))).Throws<FileNotFoundException>();
        idb.UnpackTo(folder.Path);
        await Assert.That(() => idb.UnpackTo(folder.Path)).Throws<IOException>();
        var zstdV6 = new IdbPackOptions { Version = HeaderVersion.V6, Compression = SectionCompression.Zstd };
        await Assert.That(() => IdbFile.Pack(folder.Path, Path.Combine(folder.Path, "x.i64"), zstdV6)).Throws<NotSupportedException>();
        var v5 = new IdbPackOptions { Version = HeaderVersion.V5 };
        await Assert.That(() => IdbFile.Pack(folder.Path, Path.Combine(folder.Path, "x.i64"), v5)).Throws<NotSupportedException>();
        await Assert.That(File.Exists(Path.Combine(folder.Path, "x.i64"))).IsFalse();
    }

    private static bool IsEqual(string path, Section section)
    {
        using var file = File.OpenRead(path);
        var buffer = new byte[1 << 20];
        long offset = 0;
        int read;
        while ((read = file.Read(buffer)) > 0)
        {
            if (!buffer.AsSpan(0, read).SequenceEqual(section.GetSpan(offset, read)))
                return false;
            offset += read;
        }
        return offset == section.Length;
    }

    private sealed class TempFolder : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("idbparser-parts-").FullName;

        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}
