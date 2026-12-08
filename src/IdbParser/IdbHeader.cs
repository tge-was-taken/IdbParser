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

/// <summary>Snapshot record of the file header (spec: Container, Header v5, v6 and v910).</summary>
/// <param name="Unknown">First u32, meaning unknown.</param>
/// <param name="Time">Unix time of the snapshot.</param>
public readonly record struct SnapshotRecord(uint Unknown, uint Time);

/// <summary>
/// File header. Every header byte is kept in a field, so <see cref="Encode"/> rebuilds the input
/// bytes (spec: Container). Fields a version does not have are 0.
/// </summary>
public sealed class IdbHeader
{
    internal const int SectionCount = 6;
    internal const int OpaqueLength = 16;
    internal const int DescriptionLength = 128;

    private readonly SectionInfo[] sections;
    private readonly byte[] raw;

    internal IdbHeader(IdbMagic magic, HeaderVersion version, SectionInfo[] sections, byte[] raw)
    {
        Magic = magic;
        Version = version;
        this.sections = sections;
        this.raw = raw;
    }

    public IdbMagic Magic { get; }
    public HeaderVersion Version { get; }

    /// <summary>Bytes per word in keys, altvals and packed addresses: 4 for IDA1, 8 for IDA2.</summary>
    public int WordSize => Magic == IdbMagic.Ida2 ? 8 : 4;

    /// <summary>Description text up to the first NUL.</summary>
    public string Description { get; internal init; } = "";

    /// <summary>All 128 description bytes, including stale bytes after the NUL; empty for v1 and v3.</summary>
    public ReadOnlySpan<byte> DescriptionBytes => DescriptionStorage;

    public int SnapshotCount { get; internal init; }

    public ReadOnlySpan<SnapshotRecord> Snapshots => SnapshotStorage;

    /// <summary>File offset of the snapshot record list (v5, v6, v910), 0 when there is none.</summary>
    public long SnapshotListOffset { get; internal init; }

    /// <summary>File offset of the description (v4, v5, v6).</summary>
    public uint DescriptionOffset { get; internal init; }

    /// <summary>File offset of the v910 data stream; 0 for older headers.</summary>
    public long StreamOffset { get; internal init; }

    /// <summary>Compression of the whole v910 data stream; <see cref="SectionCompression.None"/> for older headers.</summary>
    public SectionCompression StreamCompression { get; internal init; }

    /// <summary>v910 header size field at 0x06.</summary>
    public long HeaderSize { get; internal init; }

    /// <summary>16-byte value of unknown meaning (v4, v5, v6, v910); empty for v1 and v3.</summary>
    public ReadOnlySpan<byte> Opaque => OpaqueStorage;

    /// <summary>u16 at 0x04.</summary>
    public ushort Unknown04 { get; internal init; }

    /// <summary>u32 at 0x16 (v5, v6, v910).</summary>
    public uint Unknown16 { get; internal init; }

    /// <summary>u32 at 0x20 (v1, v3, v4).</summary>
    public uint Unknown20 { get; internal init; }

    /// <summary>u32 at 0x44 (v4).</summary>
    public uint Unknown44 { get; internal init; }

    /// <summary>u32 at 0x48 (v4).</summary>
    public uint Unknown48 { get; internal init; }

    /// <summary>u32 at 0x5C (v5, v6).</summary>
    public uint Unknown5C { get; internal init; }

    /// <summary>Header bytes as read from the file.</summary>
    public ReadOnlySpan<byte> RawBytes => raw;

    /// <summary>Header length in bytes, snapshot records included.</summary>
    public int Length => raw.Length;

    public ReadOnlySpan<SectionInfo> Sections => sections;

    public SectionInfo GetSection(SectionKind kind) => sections[(int)kind];

    internal byte[] DescriptionStorage { get; init; } = [];
    internal byte[] OpaqueStorage { get; init; } = [];
    internal SnapshotRecord[] SnapshotStorage { get; init; } = [];

    /// <summary>File offset of the section header (v1 to v6); 0 when the section has no offset.</summary>
    public long GetSectionHeaderOffset(SectionKind kind)
    {
        var info = sections[(int)kind];
        return info.DataOffset == 0 ? 0 : info.DataOffset - GetSectionHeaderLength();
    }

    /// <summary>Bytes of a v1 to v6 section header: u8 compression and a u32 (v1 to v4) or u64 length.</summary>
    public int GetSectionHeaderLength() => Version switch
    {
        HeaderVersion.V1 or HeaderVersion.V3 or HeaderVersion.V4 => 5,
        HeaderVersion.V910 => 0,
        _ => 9,
    };

    /// <summary>Copy with other section locations and stream compression; <see cref="RawBytes"/> stay the input's.</summary>
    internal IdbHeader WithSections(SectionInfo[] newSections, SectionCompression streamCompression) => new(Magic, Version, newSections, raw)
    {
        Description = Description,
        SnapshotCount = SnapshotCount,
        SnapshotListOffset = SnapshotListOffset,
        DescriptionOffset = DescriptionOffset,
        StreamOffset = StreamOffset,
        StreamCompression = streamCompression,
        HeaderSize = HeaderSize,
        Unknown04 = Unknown04,
        Unknown16 = Unknown16,
        Unknown20 = Unknown20,
        Unknown44 = Unknown44,
        Unknown48 = Unknown48,
        Unknown5C = Unknown5C,
        DescriptionStorage = DescriptionStorage,
        OpaqueStorage = OpaqueStorage,
        SnapshotStorage = SnapshotStorage,
    };

    /// <summary>Writes the header from its fields into <paramref name="destination"/>; returns <see cref="Length"/>.</summary>
    public int Encode(Span<byte> destination) => HeaderWriter.Write(this, destination);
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
