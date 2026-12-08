using System.Buffers.Binary;

namespace IdbParser.Tests;

public class ContainerTests
{
    public static IEnumerable<string> AllSamples() => Samples.All();

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task HeaderEncodesToInputBytes(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var header = idb.Header;
        byte[] encoded = new byte[header.Length];
        int written = header.Encode(encoded);
        await Assert.That(written).IsEqualTo(header.Length);
        await Assert.That(encoded.AsSpan().SequenceEqual(idb.GetFileBytes(0, header.Length))).IsTrue();
        await Assert.That(encoded.AsSpan().SequenceEqual(header.RawBytes)).IsTrue();
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task LayoutCoversFile(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var regions = idb.GetLayout().ToArray();
        long position = 0;
        foreach (var region in regions)
        {
            await Assert.That(region.Offset).IsEqualTo(position);
            await Assert.That(region.Length).IsGreaterThan(0L);
            position += region.Length;
        }
        await Assert.That(position).IsEqualTo(idb.FileLength);
        await Assert.That(regions.Count(r => r.Kind == FileRegionKind.Gap)).IsEqualTo(0);
        await Assert.That(CheckSectionHeaders(idb, regions)).IsNull();
    }

    [Test]
    public async Task ReadsSnapshotRecords()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.M507Snapshot));
        var header = idb.Header;
        await Assert.That(header.Snapshots.Length).IsEqualTo(1);
        await Assert.That(header.SnapshotListOffset).IsEqualTo(0xEDL);
        await Assert.That(header.Unknown16).IsEqualTo(6u);
        await Assert.That(header.Length).IsEqualTo(0xF5);
        // Spec: snapshot record time matches the description; 2026-09-14 21:43:43 local time.
        var time = DateTimeOffset.FromUnixTimeSeconds(header.Snapshots[0].Time);
        await Assert.That(time.Year).IsEqualTo(2026);
        await Assert.That(header.Opaque.Length).IsEqualTo(16);
        await Assert.That(header.DescriptionBytes.Length).IsEqualTo(128);
    }

    // Section header bytes match the compression and stored length the header model holds.
    private static string? CheckSectionHeaders(IdbFile idb, FileRegion[] regions)
    {
        foreach (var region in regions.Where(r => r.Kind == FileRegionKind.SectionHeader))
        {
            var info = idb.Header.GetSection(region.Section!.Value);
            var bytes = idb.GetFileBytes(region.Offset, (int)region.Length);
            long stored = region.Length == 9 ? (long)BinaryPrimitives.ReadUInt64LittleEndian(bytes[1..]) : BinaryPrimitives.ReadUInt32LittleEndian(bytes[1..]);
            if (bytes[0] != (byte)info.Compression || stored != info.StoredLength)
                return $"{info.Kind} section header {Convert.ToHexString(bytes)}";
        }
        return null;
    }
}
