using System.Buffers.Binary;
using System.Text;

namespace IdbParser;

/// <summary>Parses the file header (spec: Container).</summary>
internal static unsafe class HeaderReader
{
    internal const uint Signature = 0xAABBCCDD;

    internal const int Unknown04 = 0x04;
    internal const int SignatureOffset = 0x1A;
    internal const int VersionOffset = 0x1E;

    // v1 to v4 offsets of id0, id1, nam, seg, til; id2 is separate.
    internal const int V1SectionOffsets = 0x06;
    internal const int V1Unknown20 = 0x20;
    internal const int V1Checksums = 0x24;
    internal const int V1Id2Offset = 0x38;
    internal const int V1Id2Checksum = 0x3C;
    internal const int V1Length = 0x3E;
    internal const int V3Length = 0x40;
    internal const int V4DescriptionOffset = 0x40;
    internal const int V4Unknown44 = 0x44;
    internal const int V4Unknown48 = 0x48;
    internal const int V4Opaque = 0x4C;
    internal const int V4Description = 0x5C;
    internal const int V4Length = 0xDC;

    internal const int V6Unknown16 = 0x16;
    internal const int V6Checksums = 0x38;
    internal const int V6Id2Offset = 0x4C;
    internal const int V6Id2Checksum = 0x54;
    internal const int V6DescriptionOffset = 0x58;
    internal const int V6Unknown5C = 0x5C;
    internal const int V6SnapshotListOffset = 0x60;
    internal const int V6SnapshotCount = 0x68;
    internal const int V6Opaque = 0x6C;
    internal const int V6Description = 0x7C;
    internal const int V6Length = 0xFC;

    internal const int V910HeaderSize = 0x06;
    internal const int V910StreamOffset = 0x0E;
    internal const int V910Unknown16 = 0x16;
    internal const int V910Compression = 0x20;
    internal const int V910Sizes = 0x21;
    internal const int V910SnapshotListOffset = 0x51;
    internal const int V910SnapshotCount = 0x59;
    internal const int V910Opaque = 0x5D;
    internal const int V910Description = 0x6D;
    internal const int V910Length = 0xED;

    internal const int SnapshotRecordLength = 8;

    // Section offset fields of v5/v6 in SectionKind order (id0, id1, nam, seg, til).
    internal static ReadOnlySpan<byte> V6SectionOffsets => [0x06, 0x0E, 0x20, 0x28, 0x30];

    public static IdbHeader Parse(MappedFile file)
    {
        var head = Slice(file, 0, (int)Math.Min(file.Length, V910Length));
        if (head.Length < 0x20)
            throw new InvalidDataException("file too small for an IDA database header");

        IdbMagic magic = head[..4] switch
        {
            var m when m.SequenceEqual("IDA1"u8) => IdbMagic.Ida1,
            var m when m.SequenceEqual("IDA2"u8) => IdbMagic.Ida2,
            var m when m.SequenceEqual("IDA0"u8) => throw new NotSupportedException("IDA0 databases (before IDA 5.0) are not supported"),
            _ => throw new InvalidDataException("not an IDA database (bad magic)"),
        };
        if (ReadU32(head, SignatureOffset) != Signature)
            throw new InvalidDataException("bad header signature");

        var version = (HeaderVersion)ReadU16(head, VersionOffset);
        return version switch
        {
            HeaderVersion.V1 or HeaderVersion.V3 or HeaderVersion.V4 => ParseV1(file, magic, version),
            HeaderVersion.V5 or HeaderVersion.V6 => ParseV6(file, magic, version),
            HeaderVersion.V910 => ParseV910(file, magic),
            _ => throw new NotSupportedException($"header version {(ushort)version} is not supported"),
        };
    }

    private static IdbHeader ParseV1(MappedFile file, IdbMagic magic, HeaderVersion version)
    {
        int length = version switch
        {
            HeaderVersion.V1 => V1Length,
            HeaderVersion.V3 => V3Length,
            _ => V4Length,
        };
        var head = Slice(file, 0, length);
        var sections = new SectionInfo[IdbHeader.SectionCount];
        for (int i = 0; i < 5; i++)
            sections[i] = ReadSection(file, (SectionKind)i, ReadU32(head, V1SectionOffsets + i * 4), ReadU32(head, V1Checksums + i * 4), wideLength: false);
        uint id2Checksum = version == HeaderVersion.V1 ? ReadU16(head, V1Id2Checksum) : ReadU32(head, V1Id2Checksum);
        sections[(int)SectionKind.Id2] = ReadSection(file, SectionKind.Id2, ReadU32(head, V1Id2Offset), id2Checksum, wideLength: false);

        if (version != HeaderVersion.V4)
            return new IdbHeader(magic, version, sections, head.ToArray()) { Unknown04 = ReadU16(head, Unknown04), Unknown20 = ReadU32(head, V1Unknown20) };

        uint descriptionOffset = ReadU32(head, V4DescriptionOffset);
        var description = ReadDescription(file, descriptionOffset);
        return new IdbHeader(magic, version, sections, head.ToArray())
        {
            Unknown04 = ReadU16(head, Unknown04),
            Unknown20 = ReadU32(head, V1Unknown20),
            Unknown44 = ReadU32(head, V4Unknown44),
            Unknown48 = ReadU32(head, V4Unknown48),
            DescriptionOffset = descriptionOffset,
            DescriptionStorage = description.ToArray(),
            Description = ReadText(description),
            OpaqueStorage = head.Slice(V4Opaque, IdbHeader.OpaqueLength).ToArray(),
        };
    }

    private static IdbHeader ParseV6(MappedFile file, IdbMagic magic, HeaderVersion version)
    {
        var head = Slice(file, 0, V6Length);
        var sections = new SectionInfo[IdbHeader.SectionCount];
        for (int i = 0; i < 5; i++)
            sections[i] = ReadSection(file, (SectionKind)i, ReadU64(head, V6SectionOffsets[i]), ReadU32(head, V6Checksums + i * 4), wideLength: true);
        sections[(int)SectionKind.Id2] = ReadSection(file, SectionKind.Id2, ReadU64(head, V6Id2Offset), ReadU32(head, V6Id2Checksum), wideLength: true);

        uint descriptionOffset = ReadU32(head, V6DescriptionOffset);
        var description = ReadDescription(file, descriptionOffset);
        long listOffset = (long)ReadU64(head, V6SnapshotListOffset);
        int snapshotCount = (int)ReadU32(head, V6SnapshotCount);
        var snapshots = ReadSnapshots(file, listOffset, snapshotCount, V6Length, out int length);
        return new IdbHeader(magic, version, sections, Slice(file, 0, length).ToArray())
        {
            Unknown04 = ReadU16(head, Unknown04),
            Unknown16 = ReadU32(head, V6Unknown16),
            Unknown5C = ReadU32(head, V6Unknown5C),
            DescriptionOffset = descriptionOffset,
            DescriptionStorage = description.ToArray(),
            Description = ReadText(description),
            SnapshotListOffset = listOffset,
            SnapshotCount = snapshotCount,
            SnapshotStorage = snapshots,
            OpaqueStorage = head.Slice(V6Opaque, IdbHeader.OpaqueLength).ToArray(),
        };
    }

    private static IdbHeader ParseV910(MappedFile file, IdbMagic magic)
    {
        var head = Slice(file, 0, V910Length);
        long streamOffset = (long)ReadU64(head, V910StreamOffset);
        var compression = (SectionCompression)head[V910Compression];
        if (compression is not (SectionCompression.None or SectionCompression.Zstd))
            throw new NotSupportedException($"v910 stream compression {(byte)compression} is not supported");
        if ((ulong)streamOffset > (ulong)file.Length)
            throw new InvalidDataException("v910 data stream offset outside the file");

        var sections = new SectionInfo[IdbHeader.SectionCount];
        long position = 0;
        for (int i = 0; i < IdbHeader.SectionCount; i++)
        {
            long size = (long)ReadU64(head, V910Sizes + i * 8);
            if (size < 0)
                throw new InvalidDataException($"bad v910 size of {(SectionKind)i}");
            sections[i] = new SectionInfo((SectionKind)i, position, size, compression, size, 0);
            position += size;
        }
        if (compression == SectionCompression.None && streamOffset + position > file.Length)
            throw new InvalidDataException("v910 data stream extends past the end of the file");

        var description = head.Slice(V910Description, IdbHeader.DescriptionLength);
        long listOffset = (long)ReadU64(head, V910SnapshotListOffset);
        int snapshotCount = (int)ReadU32(head, V910SnapshotCount);
        var snapshots = ReadSnapshots(file, listOffset, snapshotCount, V910Length, out int length);
        return new IdbHeader(magic, HeaderVersion.V910, sections, Slice(file, 0, length).ToArray())
        {
            Unknown04 = ReadU16(head, Unknown04),
            HeaderSize = (long)ReadU64(head, V910HeaderSize),
            StreamOffset = streamOffset,
            StreamCompression = compression,
            Unknown16 = ReadU32(head, V910Unknown16),
            DescriptionStorage = description.ToArray(),
            Description = ReadText(description),
            SnapshotListOffset = listOffset,
            SnapshotCount = snapshotCount,
            SnapshotStorage = snapshots,
            OpaqueStorage = head.Slice(V910Opaque, IdbHeader.OpaqueLength).ToArray(),
        };
    }

    // Snapshot records follow the fixed header; the header ends after the last one.
    private static SnapshotRecord[] ReadSnapshots(MappedFile file, long listOffset, int count, int fixedLength, out int length)
    {
        length = fixedLength;
        if (listOffset == 0 || count <= 0)
            return [];
        if (listOffset < fixedLength || count > (file.Length - listOffset) / SnapshotRecordLength)
            throw new InvalidDataException("snapshot record list outside the file");
        var bytes = Slice(file, listOffset, count * SnapshotRecordLength);
        var records = new SnapshotRecord[count];
        for (int i = 0; i < count; i++)
            records[i] = new SnapshotRecord(ReadU32(bytes, i * SnapshotRecordLength), ReadU32(bytes, i * SnapshotRecordLength + 4));
        length = (int)(listOffset + count * SnapshotRecordLength);
        return records;
    }

    private static SectionInfo ReadSection(MappedFile file, SectionKind kind, ulong offset, uint checksum, bool wideLength)
    {
        if (offset == 0)
            return new SectionInfo(kind, 0, 0, SectionCompression.None, 0, checksum);

        int headerSize = wideLength ? 9 : 5;
        var sh = Slice(file, (long)offset, headerSize);
        var compression = (SectionCompression)sh[0];
        long stored = wideLength ? (long)ReadU64(sh, 1) : ReadU32(sh, 1);
        long dataOffset = (long)offset + headerSize;
        if (stored < 0 || stored > file.Length - dataOffset)
            throw new InvalidDataException($"{kind} section extends past the end of the file");
        long length = compression switch
        {
            SectionCompression.None => stored,
            SectionCompression.Zlib => -1,
            _ => throw new NotSupportedException($"{kind} section compression {(byte)compression} is not supported"),
        };
        return new SectionInfo(kind, dataOffset, stored, compression, length, checksum);
    }

    private static ReadOnlySpan<byte> ReadDescription(MappedFile file, uint offset)
    {
        if (offset == 0 || offset >= file.Length)
            return [];
        return Slice(file, offset, (int)Math.Min(IdbHeader.DescriptionLength, file.Length - offset));
    }

    private static string ReadText(ReadOnlySpan<byte> bytes)
    {
        int end = bytes.IndexOf((byte)0);
        return Encoding.UTF8.GetString(end >= 0 ? bytes[..end] : bytes);
    }

    private static ReadOnlySpan<byte> Slice(MappedFile file, long offset, int length)
    {
        if ((ulong)offset > (ulong)file.Length || length > file.Length - offset)
            throw new InvalidDataException($"header field at 0x{offset:X} outside the file");
        return new ReadOnlySpan<byte>(file.Pointer + offset, length);
    }

    private static ushort ReadU16(ReadOnlySpan<byte> b, int offset) => BinaryPrimitives.ReadUInt16LittleEndian(b[offset..]);
    private static uint ReadU32(ReadOnlySpan<byte> b, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(b[offset..]);
    private static ulong ReadU64(ReadOnlySpan<byte> b, int offset) => BinaryPrimitives.ReadUInt64LittleEndian(b[offset..]);
}
