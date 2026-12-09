using System.Buffers;
using System.Diagnostics;
using System.IO.Compression;

namespace IdbParser.Tests;

/// <summary>Whole-file writes: copies and uncompressed re-encodes equal the input; recompressed files reopen with equal sections.</summary>
public class IdbWriterTests
{
    public static IEnumerable<string> AllSamples() => Samples.All();

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task CopyEqualsInput(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (!IsWritable(idb))
            return;
        using var output = new TempFile();
        IdbWriter.Write(idb, output.Path);
        await Assert.That(CompareFiles(idb.Path, output.Path)).IsNull();
        await Assert.That(idb.VerifyChecksums().All(r => r.Status == ChecksumStatus.Match)).IsTrue();
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task ReencodeMatchesInput(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (!IsWritable(idb))
        {
            using var refused = new TempFile();
            await Assert.That(() => IdbWriter.Write(idb, refused.Path)).Throws<NotSupportedException>();
            return;
        }
        using var output = new TempFile();
        IdbWriter.Write(idb, output.Path, new IdbWriteOptions { Reencode = true });
        if (IsUncompressed(idb))
            await Assert.That(CompareFiles(idb.Path, output.Path)).IsNull();
        await Assert.That(CheckWritten(idb, output.Path, null)).IsNull();
    }

    // Uncompressed inputs are written compressed and compressed inputs uncompressed.
    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task RecompressReopens(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (!IsWritable(idb))
            return;
        var compression = !IsUncompressed(idb) ? SectionCompression.None
            : idb.Header.Version == HeaderVersion.V910 ? SectionCompression.Zstd : SectionCompression.Zlib;
        using var output = new TempFile();
        IdbWriter.Write(idb, output.Path, new IdbWriteOptions { Compression = compression });
        await Assert.That(CheckWritten(idb, output.Path, compression)).IsNull();
    }

    [Test]
    public async Task RefusesOlderHeaders()
    {
        foreach (string name in new[] { "kernel32-v5.0.idb", "kernel32-v6.3.idb", "kernel32-v6.4.idb" })
        {
            using var idb = IdbFile.Open(Samples.Get(name));
            using var output = new TempFile();
            await Assert.That(() => IdbWriter.Write(idb, output.Path)).Throws<NotSupportedException>();
            await Assert.That(File.Exists(output.Path)).IsFalse();
        }
    }

    [Test]
    public async Task RefusesToOverwriteInput()
    {
        using var folder = new TempFolder();
        string input = Path.Combine(folder.Path, "input.i64");
        File.Copy(Samples.Get(Samples.CtData), input);
        byte[] before = File.ReadAllBytes(input);
        using (var idb = IdbFile.Open(input))
        {
            await Assert.That(() => IdbWriter.Write(idb, input)).Throws<IOException>();
            await Assert.That(() => IdbWriter.Write(idb, Path.Combine(folder.Path, ".", "input.i64"))).Throws<IOException>();
            string symlink = Path.Combine(folder.Path, "link.i64");
            File.CreateSymbolicLink(symlink, input);
            await Assert.That(() => IdbWriter.Write(idb, symlink)).Throws<IOException>();
            string hardLink = Path.Combine(folder.Path, "hard.i64");
            if (CreateHardLink(hardLink, input))
            {
                await Assert.That(File.Exists(hardLink)).IsTrue();
                await Assert.That(() => IdbWriter.Write(idb, hardLink)).Throws<IOException>();
            }
            await Assert.That(() => IdbWriter.Write(idb, Path.Combine(folder.Path, "zstd.i64"), new IdbWriteOptions { Compression = SectionCompression.Zlib }))
                .Throws<NotSupportedException>();
        }
        await Assert.That(File.ReadAllBytes(input).AsSpan().SequenceEqual(before)).IsTrue();
        await Assert.That(Directory.EnumerateFiles(folder.Path, "*.tmp-*").Any()).IsFalse();
    }

    [Test]
    public async Task ReplacesAnOutputThatIsOpen()
    {
        using var folder = new TempFolder();
        string output = Path.Combine(folder.Path, "out.i64");
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        IdbWriter.Write(idb, output);
        using var previous = IdbFile.Open(output);
        long records = previous.Id0.RecordCount;
        IdbWriter.Write(idb, output);
        await Assert.That(previous.Id0.ComputeStats().Records).IsEqualTo(records);
        await Assert.That(CompareFiles(idb.Path, output)).IsNull();
        await Assert.That(Directory.EnumerateFiles(folder.Path).Count()).IsEqualTo(1);
    }

    [Test]
    public async Task RefusesInputWithUnpackedSections()
    {
        using var folder = new TempFolder();
        string input = Path.Combine(folder.Path, "db.i64");
        File.Copy(Samples.Get(Samples.CtData), input);
        File.WriteAllBytes(Path.Combine(folder.Path, "db.id0"), [0]);
        using var idb = IdbFile.Open(input);
        await Assert.That(() => IdbWriter.Write(idb, Path.Combine(folder.Path, "out.i64"))).Throws<IOException>();
        await Assert.That(File.Exists(Path.Combine(folder.Path, "out.i64"))).IsFalse();
    }

    [Test]
    public async Task ReplacesExistingOutput()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        using var output = new TempFile();
        File.WriteAllBytes(output.Path, [1, 2, 3]);
        IdbWriter.Write(idb, output.Path);
        await Assert.That(CompareFiles(idb.Path, output.Path)).IsNull();
        await Assert.That(Directory.EnumerateFiles(Path.GetDirectoryName(output.Path)!, Path.GetFileName(output.Path) + ".tmp-*").Any()).IsFalse();
    }

    [Test]
    public async Task WritesZstdAsOneFrame()
    {
        var input = new byte[100_000];
        new Random(1).NextBytes(input.AsSpan(0, 50_000));
        var packed = new ArrayBufferWriter<byte>();
        using (var writer = new CompressingWriter(new ZstdStreamEncoder(new ZstandardEncoder()), packed))
        {
            writer.Write(input);
            writer.Finish();
        }
        using var decoder = new ZstandardDecoder();
        var output = new byte[input.Length + 1];
        var status = decoder.Decompress(packed.WrittenSpan, output, out int consumed, out int written);
        await Assert.That(status).IsEqualTo(OperationStatus.Done);
        await Assert.That(consumed).IsEqualTo(packed.WrittenCount);
        await Assert.That(output.AsSpan(0, written).SequenceEqual(input)).IsTrue();
    }

    private static bool IsWritable(IdbFile idb) => idb.Header.Version is HeaderVersion.V6 or HeaderVersion.V910;

    private static bool IsUncompressed(IdbFile idb) => GetCompression(idb) == SectionCompression.None;

    private static SectionCompression GetCompression(IdbFile idb)
    {
        if (idb.Header.Version == HeaderVersion.V910)
            return idb.Header.StreamCompression;
        foreach (var info in idb.Header.Sections)
        {
            if (info.IsPresent && info.Compression != SectionCompression.None)
                return info.Compression;
        }
        return SectionCompression.None;
    }

    // The written file reopens, its CRCs match, its sections equal the input's and the header keeps every other field.
    private static string? CheckWritten(IdbFile input, string path, SectionCompression? compression)
    {
        using var written = IdbFile.Open(path);
        foreach (var result in written.VerifyChecksums())
        {
            if (result.Status != ChecksumStatus.Match)
                return $"checksum {result.Kind}: {result.Status}";
        }
        var a = input.Header;
        var b = written.Header;
        if (a.Magic != b.Magic || a.Version != b.Version || a.Length != b.Length || a.Unknown04 != b.Unknown04 || a.Unknown16 != b.Unknown16
            || a.Unknown5C != b.Unknown5C || a.HeaderSize != b.HeaderSize || a.StreamOffset != b.StreamOffset || a.SnapshotCount != b.SnapshotCount
            || !a.Opaque.SequenceEqual(b.Opaque) || !a.DescriptionBytes.SequenceEqual(b.DescriptionBytes) || !a.Snapshots.SequenceEqual(b.Snapshots))
            return "header fields differ";
        foreach (var info in b.Sections)
        {
            if (compression is not null && info.IsPresent && info.Compression != compression)
                return $"{info.Kind} compression {info.Compression}";
        }
        foreach (var kind in Enum.GetValues<SectionKind>())
        {
            var expected = input.GetSection(kind);
            var actual = written.GetSection(kind);
            if (expected is null || actual is null)
            {
                if ((expected?.Length ?? 0) != (actual?.Length ?? 0))
                    return $"{kind} presence differs";
                continue;
            }
            if (expected.Length != actual.Length)
                return $"{kind} length {actual.Length}, expected {expected.Length}";
            const int Chunk = 1 << 20;
            for (long done = 0; done < expected.Length; done += Chunk)
            {
                int n = (int)Math.Min(Chunk, expected.Length - done);
                if (!expected.GetSpan(done, n).SequenceEqual(actual.GetSpan(done, n)))
                    return $"{kind} differs in 0x{done:X}+0x{n:X}";
            }
        }
        return null;
    }

    private static string? CompareFiles(string expectedPath, string actualPath)
    {
        using var expected = File.OpenRead(expectedPath);
        using var actual = File.OpenRead(actualPath);
        if (expected.Length != actual.Length)
            return $"length {actual.Length}, expected {expected.Length}";
        var a = new byte[1 << 20];
        var b = new byte[1 << 20];
        for (long position = 0; position < expected.Length;)
        {
            int n = expected.ReadAtLeast(a, a.Length, throwOnEndOfStream: false);
            actual.ReadExactly(b, 0, n);
            int same = a.AsSpan(0, n).CommonPrefixLength(b.AsSpan(0, n));
            if (same < n)
                return $"first difference at 0x{position + same:X}";
            position += n;
        }
        return null;
    }

    private static bool CreateHardLink(string link, string target)
    {
        var start = OperatingSystem.IsWindows()
            ? new ProcessStartInfo("cmd.exe", ["/c", "mklink", "/H", link, target])
            : new ProcessStartInfo("ln", [target, link]);
        start.RedirectStandardOutput = true;
        using var process = Process.Start(start);
        if (process is null)
            return false;
        process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode == 0;
    }

    private sealed class TempFile : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"idbparser-write-{Guid.NewGuid():N}.i64");

        public void Dispose() => File.Delete(Path);
    }

    private sealed class TempFolder : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("idbparser-write-").FullName;

        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}
