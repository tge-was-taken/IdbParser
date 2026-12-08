using System.Buffers.Binary;

namespace IdbParser;

public enum FileRegionKind : byte
{
    Header,

    /// <summary>u8 compression and stored length before v1 to v6 section data.</summary>
    SectionHeader,

    /// <summary>Stored section bytes: v1 to v6 sections, or sections of an uncompressed v910 stream.</summary>
    SectionData,

    /// <summary>Compressed v910 data stream (zstd frames).</summary>
    Stream,

    /// <summary>u32 CRC32 after an uncompressed v910 data stream.</summary>
    StreamChecksum,

    /// <summary>Bytes no header field accounts for.</summary>
    Gap,
}

/// <summary>One byte range of the file.</summary>
/// <param name="Section">Section of a SectionHeader or SectionData region, otherwise null.</param>
public readonly record struct FileRegion(FileRegionKind Kind, SectionKind? Section, long Offset, long Length);

/// <summary>Splits a file into regions whose lengths sum to the file length (spec: Container).</summary>
internal static unsafe class FileLayout
{
    public static FileRegion[] Build(IdbHeader header, byte* file, long fileLength)
    {
        var regions = new List<FileRegion> { new(FileRegionKind.Header, null, 0, header.Length) };
        long position = header.Length;
        if (header.Version == HeaderVersion.V910)
            AddStream(header, file, fileLength, regions, ref position);
        else
            AddSections(header, regions, ref position);
        AddGap(regions, ref position, fileLength);
        return [.. regions];
    }

    private static void AddSections(IdbHeader header, List<FileRegion> regions, ref long position)
    {
        Span<int> order = stackalloc int[IdbHeader.SectionCount];
        int count = 0;
        for (int i = 0; i < IdbHeader.SectionCount; i++)
        {
            if (header.Sections[i].DataOffset != 0)
                order[count++] = i;
        }
        order[..count].Sort((a, b) => header.Sections[a].DataOffset.CompareTo(header.Sections[b].DataOffset));

        int headerLength = header.GetSectionHeaderLength();
        foreach (int i in order[..count])
        {
            var info = header.Sections[i];
            AddGap(regions, ref position, info.DataOffset - headerLength);
            if (position != info.DataOffset - headerLength)
                throw new InvalidDataException($"{info.Kind} section overlaps the previous region");
            regions.Add(new FileRegion(FileRegionKind.SectionHeader, info.Kind, position, headerLength));
            regions.Add(new FileRegion(FileRegionKind.SectionData, info.Kind, info.DataOffset, info.StoredLength));
            position = info.DataOffset + info.StoredLength;
        }
    }

    private static void AddStream(IdbHeader header, byte* file, long fileLength, List<FileRegion> regions, ref long position)
    {
        AddGap(regions, ref position, header.StreamOffset);
        if (header.StreamCompression == SectionCompression.Zstd)
        {
            long length = ZstdFrames.GetLength(file + position, fileLength - position);
            regions.Add(new FileRegion(FileRegionKind.Stream, null, position, length));
            position += length;
            return;
        }
        foreach (var info in header.Sections)
        {
            if (!info.IsPresent)
                continue;
            regions.Add(new FileRegion(FileRegionKind.SectionData, info.Kind, position, info.Length));
            position += info.Length;
        }
        if (fileLength - position >= sizeof(uint))
        {
            regions.Add(new FileRegion(FileRegionKind.StreamChecksum, null, position, sizeof(uint)));
            position += sizeof(uint);
        }
    }

    private static void AddGap(List<FileRegion> regions, ref long position, long end)
    {
        if (end <= position)
            return;
        regions.Add(new FileRegion(FileRegionKind.Gap, null, position, end - position));
        position = end;
    }
}

/// <summary>Finds the end of consecutive zstd frames from frame and block headers alone (spec: Container, Header v910).</summary>
internal static unsafe class ZstdFrames
{
    private const uint FrameMagic = 0xFD2FB528;
    private const uint SkippableMagicMask = 0xFFFFFFF0;
    private const uint SkippableMagic = 0x184D2A50;
    private const int BlockHeaderLength = 3;

    private enum BlockType : byte
    {
        Raw = 0,
        Rle = 1,
        Compressed = 2,
    }

    /// <summary>Bytes taken by the frames at <paramref name="data"/>; stops at the first byte that does not start a frame.</summary>
    public static long GetLength(byte* data, long length)
    {
        long p = 0;
        while (length - p >= sizeof(uint))
        {
            uint magic = BinaryPrimitives.ReadUInt32LittleEndian(new ReadOnlySpan<byte>(data + p, sizeof(uint)));
            long frame;
            if (magic == FrameMagic)
                frame = GetFrameLength(data + p, length - p);
            else if ((magic & SkippableMagicMask) == SkippableMagic && length - p >= 8)
                frame = 8 + (long)BinaryPrimitives.ReadUInt32LittleEndian(new ReadOnlySpan<byte>(data + p + 4, sizeof(uint)));
            else
                break;
            if (frame < 0 || frame > length - p)
                throw new InvalidDataException("truncated zstd frame");
            p += frame;
        }
        return p;
    }

    private static long GetFrameLength(byte* frame, long length)
    {
        if (length < 5)
            return -1;
        byte descriptor = frame[4];
        int contentSizeFlag = descriptor >> 6;
        bool singleSegment = (descriptor & 0x20) != 0;
        bool hasChecksum = (descriptor & 0x04) != 0;
        int dictionaryIdLength = (descriptor & 3) switch { 0 => 0, 1 => 1, 2 => 2, _ => 4 };
        int contentSizeLength = contentSizeFlag switch { 0 => singleSegment ? 1 : 0, 1 => 2, 2 => 4, _ => 8 };
        long p = 5 + (singleSegment ? 0 : 1) + dictionaryIdLength + contentSizeLength;
        while (true)
        {
            if (length - p < BlockHeaderLength)
                return -1;
            uint blockHeader = (uint)(frame[p] | frame[p + 1] << 8 | frame[p + 2] << 16);
            bool last = (blockHeader & 1) != 0;
            var type = (BlockType)((blockHeader >> 1) & 3);
            long size = blockHeader >> 3;
            p += BlockHeaderLength + type switch
            {
                BlockType.Raw or BlockType.Compressed => size,
                BlockType.Rle => 1,
                _ => throw new InvalidDataException("reserved zstd block type"),
            };
            if (last)
                break;
        }
        return p + (hasChecksum ? 4 : 0);
    }
}
