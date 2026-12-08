namespace IdbParser;

/// <summary>Database word size marker: IDA1 files use 4-byte words, IDA2 files 8-byte words.</summary>
public enum IdbMagic : byte
{
    Ida1 = 1,
    Ida2 = 2,
}

public enum HeaderVersion : ushort
{
    V1 = 1,
    V3 = 3,
    V4 = 4,
    V5 = 5,
    V6 = 6,
    V910 = 910,
}

/// <summary>Section kinds in v910 data stream order.</summary>
public enum SectionKind : byte
{
    Id0,
    Id1,
    Nam,
    Seg,
    Til,
    Id2,
}

public enum SectionCompression : byte
{
    None = 0,
    Zlib = 2,
    Zstd = 3,
}

/// <summary>
/// Location of one section. For v910 files <see cref="DataOffset"/> is relative to the start of the
/// uncompressed data stream; otherwise it is the file offset of the stored bytes.
/// </summary>
/// <param name="Length">Uncompressed length, or -1 when only known after decompression (zlib).</param>
public readonly record struct SectionInfo(
    SectionKind Kind,
    long DataOffset,
    long StoredLength,
    SectionCompression Compression,
    long Length,
    uint Checksum)
{
    public bool IsPresent => StoredLength > 0;
}

public sealed class IdbHeader
{
    internal const int SectionCount = 6;

    private readonly SectionInfo[] sections;

    internal IdbHeader(
        IdbMagic magic,
        HeaderVersion version,
        SectionInfo[] sections,
        string description,
        int snapshotCount,
        long streamOffset,
        SectionCompression streamCompression)
    {
        Magic = magic;
        Version = version;
        this.sections = sections;
        Description = description;
        SnapshotCount = snapshotCount;
        StreamOffset = streamOffset;
        StreamCompression = streamCompression;
    }

    public IdbMagic Magic { get; }
    public HeaderVersion Version { get; }

    /// <summary>Bytes per word in keys, altvals and packed addresses: 4 for IDA1, 8 for IDA2.</summary>
    public int WordSize => Magic == IdbMagic.Ida2 ? 8 : 4;

    public string Description { get; }
    public int SnapshotCount { get; }

    /// <summary>File offset of the v910 data stream; 0 for older headers.</summary>
    public long StreamOffset { get; }

    /// <summary>Compression of the whole v910 data stream; <see cref="SectionCompression.None"/> for older headers.</summary>
    public SectionCompression StreamCompression { get; }

    public ReadOnlySpan<SectionInfo> Sections => sections;

    public SectionInfo GetSection(SectionKind kind) => sections[(int)kind];
}

public enum ChecksumStatus : byte
{
    Match,
    Mismatch,
    NotStored,
    Unsupported,
}

/// <param name="Kind">Section, or null for the whole v910 data stream.</param>
public readonly record struct ChecksumResult(SectionKind? Kind, ChecksumStatus Status, uint Stored, uint Computed);
