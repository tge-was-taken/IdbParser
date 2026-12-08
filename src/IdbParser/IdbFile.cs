using System.IO.Compression;
using IdbParser.Database;
using IdbParser.Id0;
using IdbParser.Netnodes;
using IdbParser.Til;

namespace IdbParser;

/// <summary>
/// An open IDA database. Uncompressed sections are windows over one memory mapping of the file;
/// compressed sections are decompressed on first use. Not thread safe for disposal; section,
/// B-tree and netnode reads are safe from several threads.
/// </summary>
public sealed unsafe class IdbFile : IDisposable
{
    private readonly MappedFile file;
    private readonly IdbOpenOptions options;
    private readonly Section?[] sections = new Section?[IdbHeader.SectionCount];
    private readonly List<IDisposable> owners = [];
    private readonly Lock sync = new();
    private ZstandardDecoder? streamDecoder;
    private uint? streamChecksum;
    private long streamInputPosition;
    private int nextStreamSection;
    private BTree? id0;
    private NetnodeStore? netnodes;
    private DatabaseInfo? info;
    private SegmentTable? segments;
    private FunctionTable? functions;
    private NameTable? names;
    private CommentTable? comments;
    private FlagTable? flags;
    private EntryPointTable? entryPoints;
    private ImportTable? imports;
    private TilFile? localTypes;
    private FileRegion[]? layout;
    private bool disposed;

    private IdbFile(string path, MappedFile file, IdbHeader header, IdbOpenOptions options)
    {
        Path = path;
        this.file = file;
        Header = header;
        this.options = options;
    }

    public string Path { get; }
    public IdbHeader Header { get; }
    public long FileLength => file.Length;

    public static IdbFile Open(string path, IdbOpenOptions? options = null)
    {
        var mapped = MappedFile.Open(path);
        try
        {
            var header = HeaderReader.Parse(mapped);
            return new IdbFile(path, mapped, header, options ?? IdbOpenOptions.Default);
        }
        catch
        {
            mapped.Dispose();
            throw;
        }
    }

    /// <summary>Regions of the file in offset order; their lengths sum to <see cref="FileLength"/>.</summary>
    public ReadOnlySpan<FileRegion> GetLayout() => GetOrCreate(ref layout, () => FileLayout.Build(Header, file.Pointer, file.Length));

    /// <summary>File bytes through the mapping, for example the bytes of a <see cref="FileRegion"/>.</summary>
    public ReadOnlySpan<byte> GetFileBytes(long offset, int length)
    {
        if ((ulong)offset > (ulong)file.Length || (ulong)length > (ulong)(file.Length - offset))
            throw new ArgumentOutOfRangeException(nameof(offset), $"range 0x{offset:X}+0x{length:X} outside the file");
        return new ReadOnlySpan<byte>(file.Pointer + offset, length);
    }

    /// <summary>Returns the uncompressed section, or null when the database has none.</summary>
    public Section? GetSection(SectionKind kind)
    {
        var info = Header.GetSection(kind);
        if (!info.IsPresent)
            return null;
        var section = Volatile.Read(ref sections[(int)kind]);
        if (section is not null)
            return section;

        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            section = sections[(int)kind];
            if (section is null)
            {
                section = LoadSection(info);
                Volatile.Write(ref sections[(int)kind], section);
            }
            return section;
        }
    }

    /// <summary>The ID0 B-tree; throws when the database has no ID0 section.</summary>
    public BTree Id0
    {
        get
        {
            if (id0 is not null)
                return id0;
            var section = GetSection(SectionKind.Id0) ?? throw new InvalidDataException("database has no ID0 section");
            var tree = new BTree(section);
            Interlocked.CompareExchange(ref id0, tree, null);
            return id0;
        }
    }

    public NetnodeStore Netnodes
    {
        get
        {
            if (netnodes is null)
                Interlocked.CompareExchange(ref netnodes, new NetnodeStore(Id0, Header.WordSize), null);
            return netnodes;
        }
    }

    /// <summary>Root node values and idainfo.</summary>
    public DatabaseInfo Info => GetOrCreate(ref info, () => DatabaseInfo.Read(Netnodes, Segments));

    public SegmentTable Segments => GetOrCreate(ref segments, () => new SegmentTable(Netnodes));

    public FunctionTable Functions => GetOrCreate(ref functions, () => new FunctionTable(Netnodes, Info.TextEncoding, Info.NetDelta));

    public NameTable Names => GetOrCreate(ref names, () => new NameTable(Netnodes, GetSection(SectionKind.Nam), Info.NetDelta));

    public CommentTable Comments => GetOrCreate(ref comments, () => new CommentTable(Netnodes, Info.NetDelta, Info.TextEncoding));

    /// <summary>Flags per address from ID1 and ID2.</summary>
    public FlagTable Flags => GetOrCreate(ref flags, () => new FlagTable(GetSection(SectionKind.Id1), GetSection(SectionKind.Id2), Header.WordSize));

    public EntryPointTable EntryPoints => GetOrCreate(ref entryPoints, () => new EntryPointTable(Netnodes));

    public ImportTable Imports => GetOrCreate(ref imports, () => new ImportTable(Netnodes));

    /// <summary>Local types from the TIL section, or null when the database has none.</summary>
    public TilFile? LocalTypes
    {
        get
        {
            if (localTypes is null && GetSection(SectionKind.Til) is { Length: > 0 } section)
            {
                var til = TilFile.Read(section);
                // Spec: TIL, sizes and compiler of local types.
                if (Info.Compiler is { } cc && TilHeader.GetPointerSize(cc.Cm, cc.SizeInt) is > 0 and int size)
                {
                    til.PointerSize = size;
                    til.Compiler = cc.Id;
                }
                else if (Info.AppBitness is 16 or 32 or 64)
                {
                    til.PointerSize = Info.AppBitness / 8;
                }
                Interlocked.CompareExchange(ref localTypes, til, null);
            }
            return localTypes;
        }
    }

    private static T GetOrCreate<T>(ref T? field, Func<T> create)
        where T : class
    {
        var value = Volatile.Read(ref field);
        if (value is not null)
            return value;
        Interlocked.CompareExchange(ref field, create(), null);
        return field!;
    }

    public void Dispose()
    {
        lock (sync)
        {
            if (disposed)
                return;
            disposed = true;
            streamDecoder?.Dispose();
            foreach (var owner in owners)
                owner.Dispose();
            owners.Clear();
            file.Dispose();
        }
    }

    private Section LoadSection(in SectionInfo info)
    {
        if (Header.Version == HeaderVersion.V910)
        {
            if (Header.StreamCompression == SectionCompression.None)
                return new Section(info.Kind, file.Pointer + Header.StreamOffset + info.DataOffset, info.Length);
            return LoadFromStream(info.Kind);
        }

        switch (info.Compression)
        {
            case SectionCompression.None:
                return new Section(info.Kind, file.Pointer + info.DataOffset, info.Length);
            case SectionCompression.Zlib:
                using (var decoder = new ZLibDecoder())
                using (var writer = new SectionWriter(info.Kind, -1, options))
                {
                    Decompressor.Run(new ZLibStreamDecoder(decoder), file.Pointer + info.DataOffset, info.StoredLength, writer, -1);
                    return Complete(info.Kind, writer);
                }
            default:
                throw new NotSupportedException($"{info.Kind} section compression {info.Compression} is not supported");
        }
    }

    // The zstd stream has no random access: sections are decoded in order, and every present
    // section before the requested one is kept so it does not need a second pass.
    private Section LoadFromStream(SectionKind kind)
    {
        streamDecoder ??= new ZstandardDecoder();
        byte* input = file.Pointer + Header.StreamOffset;
        long inputLength = file.Length - Header.StreamOffset;
        while (nextStreamSection <= (int)kind)
        {
            var info = Header.GetSection((SectionKind)nextStreamSection);
            if (info.IsPresent)
            {
                using var writer = new SectionWriter(info.Kind, info.Length, options);
                streamInputPosition += Decompressor.Run(
                    new ZstdStreamDecoder(streamDecoder), input + streamInputPosition, inputLength - streamInputPosition, writer, info.Length);
                sections[nextStreamSection] = Complete(info.Kind, writer);
            }
            nextStreamSection++;
        }
        // Absent sections after the last present one hold no bytes; the trailer follows.
        while (nextStreamSection < IdbHeader.SectionCount && !Header.GetSection((SectionKind)nextStreamSection).IsPresent)
            nextStreamSection++;
        if (nextStreamSection == IdbHeader.SectionCount)
        {
            streamChecksum = ReadStreamTrailer(input, inputLength);
            streamDecoder.Dispose();
            streamDecoder = null;
        }
        return sections[(int)kind]!;
    }

    private uint? ReadStreamTrailer(byte* input, long inputLength)
    {
        using var writer = new SectionWriter(SectionKind.Id2, sizeof(uint), options);
        try
        {
            streamInputPosition += Decompressor.Run(
                new ZstdStreamDecoder(streamDecoder!), input + streamInputPosition, inputLength - streamInputPosition, writer, sizeof(uint));
        }
        catch (InvalidDataException)
        {
            return null;
        }
        using var owner = writer.Complete(out byte* data);
        return owner is null ? null : System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(new ReadOnlySpan<byte>(data, sizeof(uint)));
    }

    /// <summary>
    /// Checks the stored CRC32 values (spec: Container). Header v4 to v6: one result per section,
    /// over the stored bytes. v910: one result with a null kind for the whole data stream, which
    /// loads every section. v1 checksums use an unknown algorithm and report Unsupported.
    /// </summary>
    public ChecksumResult[] VerifyChecksums()
    {
        if (Header.Version == HeaderVersion.V910)
            return [VerifyStreamChecksum()];
        var results = new List<ChecksumResult>(IdbHeader.SectionCount);
        foreach (var info in Header.Sections)
        {
            if (!info.IsPresent)
                continue;
            if (Header.Version == HeaderVersion.V1)
            {
                results.Add(new ChecksumResult(info.Kind, ChecksumStatus.Unsupported, info.Checksum, 0));
                continue;
            }
            var crc = new System.IO.Hashing.Crc32();
            AppendCrc32(crc, file.Pointer + info.DataOffset, info.StoredLength);
            uint computed = crc.GetCurrentHashAsUInt32();
            results.Add(new ChecksumResult(info.Kind, computed == info.Checksum ? ChecksumStatus.Match : ChecksumStatus.Mismatch, info.Checksum, computed));
        }
        return [.. results];
    }

    private ChecksumResult VerifyStreamChecksum()
    {
        var hasher = new System.IO.Hashing.Crc32();
        long total = 0;
        foreach (var info in Header.Sections)
        {
            if (!info.IsPresent)
                continue;
            var section = GetSection(info.Kind)!;
            AppendCrc32(hasher, section.Pointer, section.Length);
            total += info.Length;
        }
        uint crc = hasher.GetCurrentHashAsUInt32();
        uint? stored;
        if (Header.StreamCompression == SectionCompression.None)
        {
            long at = Header.StreamOffset + total;
            stored = at + sizeof(uint) <= file.Length
                ? System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(new ReadOnlySpan<byte>(file.Pointer + at, sizeof(uint)))
                : null;
        }
        else
        {
            stored = streamChecksum;
        }
        if (stored is null)
            return new ChecksumResult(null, ChecksumStatus.NotStored, 0, crc);
        return new ChecksumResult(null, stored == crc ? ChecksumStatus.Match : ChecksumStatus.Mismatch, stored.Value, crc);
    }

    private static void AppendCrc32(System.IO.Hashing.Crc32 crc, byte* data, long length)
    {
        const int Chunk = 1 << 30;
        for (long done = 0; done < length; done += Chunk)
            crc.Append(new ReadOnlySpan<byte>(data + done, (int)Math.Min(Chunk, length - done)));
    }

    private Section Complete(SectionKind kind, SectionWriter writer)
    {
        var owner = writer.Complete(out byte* data);
        if (owner is not null)
            owners.Add(owner);
        return new Section(kind, data, writer.Length);
    }
}
