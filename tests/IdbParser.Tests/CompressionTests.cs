using System.Buffers;
using System.IO.Compression;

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

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CompressedBytesIgnoreSpanSizes(bool zstd)
    {
        var input = new byte[700_032];
        var random = new Random(3);
        for (int i = 0; i < input.Length; i += 64)
            input[i + random.Next(64)] = (byte)random.Next(4);
        byte[] reference = Compress(input, zstd, writeSizes: [input.Length], outputSize: 1 << 20);
        await Assert.That(Compress(input, zstd, writeSizes: [1, 7, 4096, 200_000], outputSize: 5).AsSpan().SequenceEqual(reference)).IsTrue();
        await Assert.That(Compress(input, zstd, writeSizes: [131_071, 3], outputSize: 70_000).AsSpan().SequenceEqual(reference)).IsTrue();
    }

    private static byte[] Compress(byte[] input, bool zstd, int[] writeSizes, int outputSize)
    {
        var output = new SmallSpanWriter(outputSize);
        IStreamEncoder encoder = zstd ? new ZstdStreamEncoder(new ZstandardEncoder(3)) : new ZLibStreamEncoder(new ZLibEncoder(6));
        using (var writer = new CompressingWriter(encoder, output))
        {
            int offset = 0;
            for (int i = 0; offset < input.Length; i++)
            {
                int n = Math.Min(writeSizes[i % writeSizes.Length], input.Length - offset);
                input.AsSpan(offset, n).CopyTo(writer.GetSpan(n));
                writer.Advance(n);
                offset += n;
            }
            writer.Finish();
        }
        return output.Data.ToArray();
    }

    /// <summary>Hands out spans of at most <c>limit</c> bytes beyond the size hint.</summary>
    private sealed class SmallSpanWriter(int limit) : IBufferWriter<byte>
    {
        private byte[] scratch = [];

        public List<byte> Data { get; } = [];

        public void Advance(int count) => Data.AddRange(scratch.AsSpan(0, count));

        public Memory<byte> GetMemory(int sizeHint = 0) => scratch = new byte[Math.Max(sizeHint, limit)];

        public Span<byte> GetSpan(int sizeHint = 0) => GetMemory(sizeHint).Span;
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
