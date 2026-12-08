using System.Buffers.Binary;
using static IdbParser.HeaderReader;

namespace IdbParser;

/// <summary>Writes a file header from <see cref="IdbHeader"/> fields (spec: Container).</summary>
internal static class HeaderWriter
{
    public static int GetLength(IdbHeader header)
    {
        int fixedLength = header.Version switch
        {
            HeaderVersion.V1 => V1Length,
            HeaderVersion.V3 => V3Length,
            HeaderVersion.V4 => V4Length,
            HeaderVersion.V910 => V910Length,
            _ => V6Length,
        };
        if (header.SnapshotListOffset == 0 || header.Snapshots.IsEmpty)
            return fixedLength;
        return checked((int)(header.SnapshotListOffset + header.Snapshots.Length * SnapshotRecordLength));
    }

    public static int Write(IdbHeader header, Span<byte> destination)
    {
        int length = GetLength(header);
        if (destination.Length < length)
            throw new ArgumentException($"{nameof(destination)} needs {length} bytes", nameof(destination));
        var d = destination[..length];
        d.Clear();
        (header.Magic == IdbMagic.Ida2 ? "IDA2"u8 : "IDA1"u8).CopyTo(d);
        WriteU16(d, Unknown04, header.Unknown04);
        WriteU32(d, SignatureOffset, Signature);
        WriteU16(d, VersionOffset, (ushort)header.Version);
        switch (header.Version)
        {
            case HeaderVersion.V1 or HeaderVersion.V3 or HeaderVersion.V4:
                WriteV1(header, d);
                break;
            case HeaderVersion.V5 or HeaderVersion.V6:
                WriteV6(header, d);
                break;
            default:
                WriteV910(header, d);
                break;
        }
        return length;
    }

    private static void WriteV1(IdbHeader header, Span<byte> d)
    {
        for (int i = 0; i < 5; i++)
        {
            WriteU32(d, V1SectionOffsets + i * 4, checked((uint)header.GetSectionHeaderOffset((SectionKind)i)));
            WriteU32(d, V1Checksums + i * 4, header.Sections[i].Checksum);
        }
        WriteU32(d, V1Unknown20, header.Unknown20);
        WriteU32(d, V1Id2Offset, checked((uint)header.GetSectionHeaderOffset(SectionKind.Id2)));
        uint id2Checksum = header.GetSection(SectionKind.Id2).Checksum;
        if (header.Version == HeaderVersion.V1)
            WriteU16(d, V1Id2Checksum, checked((ushort)id2Checksum));
        else
            WriteU32(d, V1Id2Checksum, id2Checksum);
        if (header.Version != HeaderVersion.V4)
            return;
        WriteU32(d, V4DescriptionOffset, header.DescriptionOffset);
        WriteU32(d, V4Unknown44, header.Unknown44);
        WriteU32(d, V4Unknown48, header.Unknown48);
        header.Opaque.CopyTo(d[V4Opaque..]);
        header.DescriptionBytes.CopyTo(d[V4Description..]);
    }

    private static void WriteV6(IdbHeader header, Span<byte> d)
    {
        for (int i = 0; i < 5; i++)
        {
            WriteU64(d, V6SectionOffsets[i], (ulong)header.GetSectionHeaderOffset((SectionKind)i));
            WriteU32(d, V6Checksums + i * 4, header.Sections[i].Checksum);
        }
        WriteU32(d, V6Unknown16, header.Unknown16);
        WriteU64(d, V6Id2Offset, (ulong)header.GetSectionHeaderOffset(SectionKind.Id2));
        WriteU32(d, V6Id2Checksum, header.GetSection(SectionKind.Id2).Checksum);
        WriteU32(d, V6DescriptionOffset, header.DescriptionOffset);
        WriteU32(d, V6Unknown5C, header.Unknown5C);
        WriteU64(d, V6SnapshotListOffset, (ulong)header.SnapshotListOffset);
        WriteU32(d, V6SnapshotCount, (uint)header.SnapshotCount);
        header.Opaque.CopyTo(d[V6Opaque..]);
        header.DescriptionBytes.CopyTo(d[V6Description..]);
        WriteSnapshots(header, d);
    }

    private static void WriteV910(IdbHeader header, Span<byte> d)
    {
        WriteU64(d, V910HeaderSize, (ulong)header.HeaderSize);
        WriteU64(d, V910StreamOffset, (ulong)header.StreamOffset);
        WriteU32(d, V910Unknown16, header.Unknown16);
        d[V910Compression] = (byte)header.StreamCompression;
        for (int i = 0; i < IdbHeader.SectionCount; i++)
            WriteU64(d, V910Sizes + i * 8, (ulong)header.Sections[i].Length);
        WriteU64(d, V910SnapshotListOffset, (ulong)header.SnapshotListOffset);
        WriteU32(d, V910SnapshotCount, (uint)header.SnapshotCount);
        header.Opaque.CopyTo(d[V910Opaque..]);
        header.DescriptionBytes.CopyTo(d[V910Description..]);
        WriteSnapshots(header, d);
    }

    private static void WriteSnapshots(IdbHeader header, Span<byte> d)
    {
        if (header.SnapshotListOffset == 0)
            return;
        int p = (int)header.SnapshotListOffset;
        foreach (var record in header.Snapshots)
        {
            WriteU32(d, p, record.Unknown);
            WriteU32(d, p + 4, record.Time);
            p += SnapshotRecordLength;
        }
    }

    private static void WriteU16(Span<byte> b, int offset, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(b[offset..], value);
    private static void WriteU32(Span<byte> b, int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(b[offset..], value);
    private static void WriteU64(Span<byte> b, int offset, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(b[offset..], value);
}
