using System.Buffers.Binary;
using System.Text;

namespace IdbParser;

/// <summary>Parses the file header (spec: Container).</summary>
internal static unsafe class HeaderReader
{
    private const uint Signature = 0xAABBCCDD;
    private const int DescriptionLength = 128;

    // v1 to v4 offsets of id0, id1, nam, seg, til; id2 is separate.
    private const int V1SectionOffsets = 0x06;
    private const int V1Checksums = 0x24;
    private const int V1Id2Offset = 0x38;
    private const int V1Id2Checksum = 0x3C;
    private const int V4DescriptionOffset = 0x40;

    private const int V6Checksums = 0x38;
    private const int V6Id2Offset = 0x4C;
    private const int V6Id2Checksum = 0x54;
    private const int V6DescriptionOffset = 0x58;
    private const int V6SnapshotCount = 0x68;

    private const int V910StreamOffset = 0x0E;
    private const int V910Compression = 0x20;
    private const int V910Sizes = 0x21;
    private const int V910SnapshotCount = 0x59;
    private const int V910Description = 0x6D;

    // Section offset fields of v5/v6 in SectionKind order (id0, id1, nam, seg, til).
    private static ReadOnlySpan<byte> V6SectionOffsets => [0x06, 0x0E, 0x20, 0x28, 0x30];

    public static IdbHeader Parse(MappedFile file)
    {
        var head = Slice(file, 0, (int)Math.Min(file.Length, 0x200));
        if (head.Length < 0x20)
            throw new InvalidDataException("file too small for an IDA database header");

        IdbMagic magic = head[..4] switch
        {
            var m when m.SequenceEqual("IDA1"u8) => IdbMagic.Ida1,
            var m when m.SequenceEqual("IDA2"u8) => IdbMagic.Ida2,
            var m when m.SequenceEqual("IDA0"u8) => throw new NotSupportedException("IDA0 databases (before IDA 5.0) are not supported"),
            _ => throw new InvalidDataException("not an IDA database (bad magic)"),
        };
        if (ReadU32(head, 0x1A) != Signature)
            throw new InvalidDataException("bad header signature");

        var version = (HeaderVersion)ReadU16(head, 0x1E);
        return version switch
        {
            HeaderVersion.V1 or HeaderVersion.V3 or HeaderVersion.V4 => ParseV1(file, head, magic, version),
            HeaderVersion.V5 or HeaderVersion.V6 => ParseV6(file, head, magic, version),
            HeaderVersion.V910 => ParseV910(file, head, magic),
            _ => throw new NotSupportedException($"header version {(ushort)version} is not supported"),
        };
    }

    private static IdbHeader ParseV1(MappedFile file, ReadOnlySpan<byte> head, IdbMagic magic, HeaderVersion version)
    {
        var sections = new SectionInfo[IdbHeader.SectionCount];
        for (int i = 0; i < 5; i++)
            sections[i] = ReadSection(file, (SectionKind)i, ReadU32(head, V1SectionOffsets + i * 4), ReadU32(head, V1Checksums + i * 4), wideLength: false);
        uint id2Checksum = version == HeaderVersion.V1 ? ReadU16(head, V1Id2Checksum) : ReadU32(head, V1Id2Checksum);
        sections[(int)SectionKind.Id2] = ReadSection(file, SectionKind.Id2, ReadU32(head, V1Id2Offset), id2Checksum, wideLength: false);

        string description = "";
        if (version == HeaderVersion.V4)
            description = ReadDescription(file, ReadU32(head, V4DescriptionOffset));
        return new IdbHeader(magic, version, sections, description, 0, 0, SectionCompression.None);
    }

    private static IdbHeader ParseV6(MappedFile file, ReadOnlySpan<byte> head, IdbMagic magic, HeaderVersion version)
    {
        var sections = new SectionInfo[IdbHeader.SectionCount];
        for (int i = 0; i < 5; i++)
            sections[i] = ReadSection(file, (SectionKind)i, ReadU64(head, V6SectionOffsets[i]), ReadU32(head, V6Checksums + i * 4), wideLength: true);
        sections[(int)SectionKind.Id2] = ReadSection(file, SectionKind.Id2, ReadU64(head, V6Id2Offset), ReadU32(head, V6Id2Checksum), wideLength: true);

        string description = ReadDescription(file, ReadU32(head, V6DescriptionOffset));
        int snapshots = (int)ReadU32(head, V6SnapshotCount);
        return new IdbHeader(magic, version, sections, description, snapshots, 0, SectionCompression.None);
    }

    private static IdbHeader ParseV910(MappedFile file, ReadOnlySpan<byte> head, IdbMagic magic)
    {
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

        string description = ReadText(head.Slice(V910Description, Math.Min(DescriptionLength, head.Length - V910Description)));
        int snapshots = (int)ReadU32(head, V910SnapshotCount);
        return new IdbHeader(magic, HeaderVersion.V910, sections, description, snapshots, streamOffset, compression);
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

    private static string ReadDescription(MappedFile file, uint offset)
    {
        if (offset == 0 || offset >= file.Length)
            return "";
        return ReadText(Slice(file, offset, (int)Math.Min(DescriptionLength, file.Length - offset)));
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
