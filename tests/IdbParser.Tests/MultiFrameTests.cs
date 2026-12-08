using System.Buffers.Binary;
using System.IO.Compression;

namespace IdbParser.Tests;

public class MultiFrameTests
{
    [Test]
    public async Task ZstdStreamSpanningFramesDecodes()
    {
        // ID0 1.5 MB, ID1 0.5 MB; the frame boundary falls inside ID0.
        var id0 = new byte[1_500_000];
        var id1 = new byte[500_000];
        new Random(1).NextBytes(id0);
        new Random(2).NextBytes(id1);
        byte[] stream = [.. id0, .. id1];

        string path = Path.GetTempFileName();
        try
        {
            await File.WriteAllBytesAsync(path, BuildV910(stream, frameSplit: 1_000_000, id0.Length, id1.Length));
            foreach (long limit in new long[] { long.MaxValue, 100_000 })
            {
                using var idb = IdbFile.Open(path, new IdbOpenOptions { InMemoryLimit = limit });
                await Assert.That(Same(idb.GetSection(SectionKind.Id1), id1)).IsTrue();
                await Assert.That(Same(idb.GetSection(SectionKind.Id0), id0)).IsTrue();
            }
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static bool Same(Section? section, byte[] expected) =>
        section is not null && section.Length == expected.Length && section.AsSpan().SequenceEqual(expected);

    private static byte[] BuildV910(byte[] data, int frameSplit, long id0Length, long id1Length)
    {
        const int StreamOffset = 0xED;
        var header = new byte[StreamOffset];
        "IDA2"u8.CopyTo(header);
        BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(0x06), 0x6D);
        BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(0x0E), StreamOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(0x1A), 0xAABBCCDD);
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(0x1E), 910);
        header[0x20] = (byte)SectionCompression.Zstd;
        BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(0x21), (ulong)id0Length);
        BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(0x29), (ulong)id1Length);

        using var output = new MemoryStream();
        output.Write(header);
        foreach (var part in new[] { data.AsMemory(0, frameSplit), data.AsMemory(frameSplit) })
        {
            using var zstd = new ZstandardStream(output, CompressionMode.Compress, leaveOpen: true);
            zstd.Write(part.Span);
        }
        output.Write(new byte[4]);
        return output.ToArray();
    }
}
