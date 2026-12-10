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
public sealed unsafe partial class IdbFile : IDisposable
{
    private const int SpoolChunk = 1 << 20;
    private const int ChecksumChunk = 1 << 24;

    private readonly MappedFile file;
    private readonly IdbOpenOptions options;
    private readonly Section?[] sections = new Section?[IdbHeader.SectionCount];
    private readonly List<IDisposable> owners = [];
    private readonly SemaphoreSlim loadLock = new(1, 1);
    private ZstandardDecoder? streamDecoder;
    private uint? streamChecksum;
    private long streamInputPosition;
    private int nextStreamSection;
    private BTree? id0;
    private NetnodeStore? netnodes;
    private InfoSnapshot? info;
    private SegmentTable? segments;
    private FunctionTable? functions;
    private NameTable? names;
    private CommentTable? comments;
    private FlagTable? flags;
    private ItemTable? items;
    private EntryPointTable? entryPoints;
    private ImportTable? imports;
    private TilFile? localTypes;
    private LocalTypeTable? typeTable;
    private List<TilFile>? openedBaseTils;
    private FileRegion[]? layout;
    private bool disposed;

    private IdbFile(string path, MappedFile file, IdbHeader header, IdbOpenOptions options, bool isSpooled)
    {
        Path = path;
        this.file = file;
        file.ReleaseInterval = options.PageReleaseInterval;
        Header = header;
        this.options = options;
        IsSpooled = isSpooled;
    }

    /// <summary>The database path; for a stream input copied to a temporary file, that file's name.</summary>
    public string Path { get; }

    /// <summary>Set when the input was a stream copied to a temporary file.</summary>
    internal bool IsSpooled { get; }
    public IdbHeader Header { get; }
    public long FileLength => file.Length;

    /// <summary>Maps the file. Compressed sections are decompressed on first use, or by <see cref="LoadSections"/>.</summary>
    public static IdbFile Open(string path, IdbOpenOptions? options = null) =>
        Create(path, MappedFile.Open(path), options, isSpooled: false);

    /// <summary>
    /// Opens a database from a stream. A <see cref="FileStream"/> is mapped and must stay open until
    /// the database is disposed; other streams are copied to a temporary file from their position.
    /// </summary>
    public static IdbFile Open(Stream stream, IdbOpenOptions? options = null, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        options ??= IdbOpenOptions.Default;
        if (stream is FileStream { CanSeek: true, CanRead: true } fileStream)
            return Create(fileStream.Name, MappedFile.Open(fileStream, leaveOpen: true), options, isSpooled: false);
        var spool = SectionWriter.CreateTempFile(options.TempDirectory, "idb", asynchronous: false);
        try
        {
            var buffer = new byte[SpoolChunk];
            var reporter = new ProgressReporter(progress, IdbStage.Spool, GetRemaining(stream));
            long done = 0;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int n = stream.Read(buffer);
                if (n == 0)
                    break;
                RandomAccess.Write(spool.SafeFileHandle, buffer.AsSpan(0, n), done);
                done += n;
                reporter.Report(done);
            }
            reporter.Finish();
        }
        catch
        {
            spool.Dispose();
            throw;
        }
        return Create(spool.Name, MappedFile.Open(spool), options, isSpooled: true);
    }

    private static IdbFile Create(string path, MappedFile mapped, IdbOpenOptions? options, bool isSpooled)
    {
        try
        {
            var header = HeaderReader.Parse(mapped);
            return new IdbFile(path, mapped, header, options ?? IdbOpenOptions.Default, isSpooled);
        }
        catch
        {
            mapped.Dispose();
            throw;
        }
    }

    private static long GetRemaining(Stream stream) => stream.CanSeek ? Math.Max(stream.Length - stream.Position, 0) : -1;

    /// <summary>Regions of the file in offset order; their lengths sum to <see cref="FileLength"/>.</summary>
    public ReadOnlySpan<FileRegion> GetLayout() => GetOrCreate(ref layout, () => FileLayout.Build(Header, file.Pointer, file.Length));

    /// <summary>File bytes through the mapping, for example the bytes of a <see cref="FileRegion"/>.</summary>
    /// <summary>Records bytes read from the input file mapping; see <see cref="MappedFile.CountRead"/>.</summary>
    internal void CountRead(long bytes) => file.CountRead(bytes);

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

        loadLock.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var reporter = new ProgressReporter(null, IdbStage.Decompress, 0);
            long done = 0;
            LoadLocked(kind, ref reporter, ref done, CancellationToken.None);
            return sections[(int)kind]!;
        }
        finally
        {
            loadLock.Release();
        }
    }

    /// <summary>Decompresses every compressed section now, so later section reads do no decompression.</summary>
    public void LoadSections(IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default) =>
        LoadSections(SectionMask.All, progress, cancellationToken);

    internal void LoadSections(SectionMask mask, IProgress<IdbProgress>? progress, CancellationToken cancellationToken)
    {
        if (!HasPendingLoads(mask))
            return;
        loadLock.Wait(cancellationToken);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var reporter = new ProgressReporter(progress, IdbStage.Decompress, GetLoadTotal(mask));
            long done = 0;
            for (int i = 0; i < IdbHeader.SectionCount; i++)
            {
                if ((mask & SectionMasks.Of((SectionKind)i)) != 0)
                    LoadLocked((SectionKind)i, ref reporter, ref done, cancellationToken);
            }
            reporter.Finish();
        }
        finally
        {
            loadLock.Release();
        }
    }

    // Decodes what is needed to make the section of kind available; caller holds the load lock.
    private void LoadLocked(SectionKind kind, ref ProgressReporter reporter, ref long done, CancellationToken cancellationToken)
    {
        while (BeginLoad(kind, asynchronous: false) is { } load)
        {
            try
            {
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (load.Writer.NeedsFlush)
                        load.Writer.Flush();
                    if (load.IsDone)
                        break;
                    load.Step();
                    reporter.Report(done + load.Consumed);
                }
                load.Writer.Flush();
            }
            catch
            {
                AbortLoad(load);
                throw;
            }
            done += load.Consumed;
            EndLoad(load);
        }
    }

    private bool IsCompressed(in SectionInfo info) => Header.Version == HeaderVersion.V910
        ? Header.StreamCompression != SectionCompression.None
        : info.Compression != SectionCompression.None;

    private bool HasPendingLoads(SectionMask mask)
    {
        foreach (var info in Header.Sections)
        {
            if ((mask & SectionMasks.Of(info.Kind)) != 0 && info.IsPresent && IsCompressed(info) && Volatile.Read(ref sections[(int)info.Kind]) is null)
                return true;
        }
        return false;
    }

    // Decompress progress units: compressed bytes still to read.
    private long GetLoadTotal(SectionMask mask)
    {
        if (Header.Version == HeaderVersion.V910)
            return file.Length - Header.StreamOffset - streamInputPosition;
        long total = 0;
        foreach (var info in Header.Sections)
        {
            if ((mask & SectionMasks.Of(info.Kind)) != 0 && info.IsPresent && IsCompressed(info) && sections[(int)info.Kind] is null)
                total += info.StoredLength;
        }
        return total;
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

    /// <summary>Root node values and idainfo, read again after ID0 edits.</summary>
    public DatabaseInfo Info
    {
        get
        {
            int version = Netnodes.ChangeVersion;
            var current = Volatile.Read(ref info);
            if (current is not null && current.Version == version)
                return current.Value;
            var value = DatabaseInfo.Read(Netnodes, Segments);
            Volatile.Write(ref info, new InfoSnapshot(value, version));
            return value;
        }
    }

    public SegmentTable Segments => GetOrCreate(ref segments, () => new SegmentTable(Netnodes, this));

    /// <summary>Reads the folder tree of a list view as stored now (edits included); false when absent.</summary>
    public bool TryGetFolderTree(FolderView view, out FolderTree tree)
    {
        string node = view switch
        {
            FolderView.Names => "$ dirtree/names",
            FolderView.Functions => "$ dirtree/funcs",
            FolderView.LocalTypes => "$ dirtree/tinfos",
            FolderView.Structs => "$ dirtree/structs",
            FolderView.Enums => "$ dirtree/enums",
            FolderView.Imports => "$ dirtree/imports",
            _ => throw new ArgumentOutOfRangeException(nameof(view)),
        };
        tree = null!;
        return Netnodes.TryGetNode(node, out var found) && FolderTree.TryLoad(found, out tree);
    }

    public FunctionTable Functions => GetOrCreate(ref functions, () => new FunctionTable(Netnodes, Info.TextEncoding, Info.NetDelta, () => Flags, () => Segments));

    public NameTable Names => GetOrCreate(ref names, () => new NameTable(Netnodes, GetSection(SectionKind.Nam), Info.NetDelta, () => Flags));

    public CommentTable Comments => GetOrCreate(ref comments, () => new CommentTable(Netnodes, Info.NetDelta, Info.TextEncoding, () => Flags));

    /// <summary>Flags per address from ID1 and ID2.</summary>
    public FlagTable Flags => GetOrCreate(ref flags, () => new FlagTable(GetSection(SectionKind.Id1), GetSection(SectionKind.Id2), Header.WordSize));

    /// <summary>Item edits: undefine, create data, operand types.</summary>
    public ItemTable Items => GetOrCreate(ref items, () => new ItemTable(Netnodes, Info.NetDelta, () => Flags, () => Functions, () => Segments));

    public EntryPointTable EntryPoints => GetOrCreate(ref entryPoints, () => new EntryPointTable(Netnodes));

    public ImportTable Imports => GetOrCreate(ref imports, () => new ImportTable(Netnodes));

    /// <summary>Local types from the TIL section with any edits applied, or null when the database has none.</summary>
    public TilFile? LocalTypes => Volatile.Read(ref typeTable)?.Current ?? GetStoredLocalTypes();

    /// <summary>Local type edits: add, replace, rename, delete, alias.</summary>
    public LocalTypeTable Types => GetOrCreate(ref typeTable, () => new LocalTypeTable(Netnodes, GetStoredLocalTypes, GetBaseTils, () => Registers));

    // Options.BaseTils, else the bases the TIL header names, opened from Options.TilDirectory.
    private IReadOnlyList<TilFile>? GetBaseTils()
    {
        if (options.BaseTils is { } given)
            return given;
        if (options.TilDirectory is null || GetStoredLocalTypes() is not { } til)
            return null;
        if (Volatile.Read(ref openedBaseTils) is null)
        {
            var opened = TilFile.OpenBases(til, [options.TilDirectory]);
            if (Interlocked.CompareExchange(ref openedBaseTils, opened, null) is not null)
            {
                foreach (var baseTil in opened)
                    baseTil.Dispose();
            }
        }
        return openedBaseTils;
    }

    private TilFile? GetStoredLocalTypes()
    {
        if (localTypes is null && GetSection(SectionKind.Til) is { Length: > 0 } section)
        {
            var til = TilFile.Read(section);
            // Spec: TIL, sizes and compiler of local types.
            if (Info.Compiler is { } cc && TilHeader.GetPointerSize(cc.Cm, cc.SizeInt) is > 0 and int size)
            {
                til.PointerSize = size;
                til.Compiler = cc.Id;
                if (til.Header.SizeLongDouble == 0 && cc.SizeLongDouble != 0)
                    til.LongDoubleSize = cc.SizeLongDouble;
            }
            else if (Info.AppBitness is 16 or 32 or 64)
            {
                til.PointerSize = Info.AppBitness / 8;
            }
            Interlocked.CompareExchange(ref localTypes, til, null);
        }
        return localTypes;
    }

    /// <summary>Whether typed edits changed the section, so a writer must encode it instead of copying.</summary>
    internal bool HasEdits(SectionKind kind) => kind switch
    {
        SectionKind.Id0 => Volatile.Read(ref id0)?.Overlay is { Count: > 0 },
        SectionKind.Id1 => Volatile.Read(ref flags)?.HasId1Edits == true,
        SectionKind.Id2 => Volatile.Read(ref flags)?.HasId2Edits == true,
        SectionKind.Nam => Volatile.Read(ref names)?.HasEdits == true,
        SectionKind.Til => Volatile.Read(ref typeTable)?.HasEdits == true,
        _ => false,
    };

    private sealed record InfoSnapshot(DatabaseInfo Value, int Version);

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
        loadLock.Wait();
        try
        {
            if (disposed)
                return;
            disposed = true;
            streamDecoder?.Dispose();
            foreach (var owner in owners)
                owner.Dispose();
            owners.Clear();
            foreach (var baseTil in openedBaseTils ?? [])
                baseTil.Dispose();
            file.Dispose();
        }
        finally
        {
            loadLock.Release();
        }
    }

    // The next decode needed before the section of kind is available, or null once it is. The zstd
    // stream has no random access: sections are decoded in order and every present section before
    // the requested one is kept so it needs no second pass.
    private SectionLoad? BeginLoad(SectionKind kind, bool asynchronous)
    {
        var info = Header.GetSection(kind);
        if (!info.IsPresent || sections[(int)kind] is not null)
            return null;
        if (Header.Version == HeaderVersion.V910)
        {
            if (Header.StreamCompression == SectionCompression.None)
            {
                Volatile.Write(ref sections[(int)kind], new Section(kind, file.Pointer + Header.StreamOffset + info.DataOffset, info.Length, file));
                return null;
            }
            while (!Header.GetSection((SectionKind)nextStreamSection).IsPresent)
                nextStreamSection++;
            var next = Header.GetSection((SectionKind)nextStreamSection);
            streamDecoder ??= new ZstandardDecoder();
            long position = Header.StreamOffset + streamInputPosition;
            return new SectionLoad(next.Kind, new SectionWriter(next.Kind, next.Length, options, asynchronous), null, streamDecoder,
                file.Pointer + position, file.Length - position, next.Length);
        }

        switch (info.Compression)
        {
            case SectionCompression.None:
                Volatile.Write(ref sections[(int)kind], new Section(kind, file.Pointer + info.DataOffset, info.Length, file));
                return null;
            case SectionCompression.Zlib:
                return new SectionLoad(kind, new SectionWriter(kind, -1, options, asynchronous), new ZLibDecoder(), null,
                    file.Pointer + info.DataOffset, info.StoredLength, -1);
            default:
                throw new NotSupportedException($"{kind} section compression {info.Compression} is not supported");
        }
    }

    private void EndLoad(SectionLoad load)
    {
        var owner = load.Writer.Complete(out byte* data);
        if (owner is MappedFile spilled)
            spilled.ReleaseInterval = options.PageReleaseInterval;
        var section = new Section(load.Kind, data, load.Writer.Length, owner as MappedFile);
        load.Dispose();
        bool keep = sections[(int)load.Kind] is null;
        if (owner is not null)
        {
            if (keep)
                owners.Add(owner);
            else
                owner.Dispose();
        }
        if (keep)
            Volatile.Write(ref sections[(int)load.Kind], section);
        if (Header.Version != HeaderVersion.V910)
            return;

        streamInputPosition += load.Consumed;
        nextStreamSection++;
        // Absent sections after the last present one hold no bytes; the trailer follows.
        while (nextStreamSection < IdbHeader.SectionCount && !Header.GetSection((SectionKind)nextStreamSection).IsPresent)
            nextStreamSection++;
        if (nextStreamSection == IdbHeader.SectionCount)
        {
            streamChecksum = ReadStreamTrailer(file.Pointer + Header.StreamOffset, file.Length - Header.StreamOffset);
            streamDecoder!.Dispose();
            streamDecoder = null;
        }
    }

    // A failed or cancelled zstd decode leaves the stream mid-frame: start over from the stream
    // start; sections already decoded are decoded again and dropped.
    private void AbortLoad(SectionLoad load)
    {
        load.Dispose();
        if (Header.Version != HeaderVersion.V910)
            return;
        streamDecoder?.Dispose();
        streamDecoder = null;
        streamInputPosition = 0;
        nextStreamSection = 0;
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
    public ChecksumResult[] VerifyChecksums(IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (Header.Version == HeaderVersion.V910)
            LoadSections(progress, cancellationToken);
        return ComputeChecksums(progress, cancellationToken);
    }

    private ChecksumResult[] ComputeChecksums(IProgress<IdbProgress>? progress, CancellationToken cancellationToken)
    {
        bool stream = Header.Version == HeaderVersion.V910;
        long total = 0;
        foreach (var info in Header.Sections)
        {
            if (info.IsPresent && Header.Version != HeaderVersion.V1)
                total += stream ? info.Length : info.StoredLength;
        }
        var reporter = new ProgressReporter(progress, IdbStage.Checksum, total);
        long done = 0;
        ChecksumResult[] results;
        if (stream)
        {
            results = [VerifyStreamChecksum(ref reporter, ref done, cancellationToken)];
        }
        else
        {
            var list = new List<ChecksumResult>(IdbHeader.SectionCount);
            foreach (var info in Header.Sections)
            {
                if (!info.IsPresent)
                    continue;
                if (Header.Version == HeaderVersion.V1)
                {
                    list.Add(new ChecksumResult(info.Kind, ChecksumStatus.Unsupported, info.Checksum, 0));
                    continue;
                }
                var crc = new System.IO.Hashing.Crc32();
                AppendCrc32(crc, file.Pointer + info.DataOffset, info.StoredLength, ref reporter, ref done, cancellationToken);
                uint computed = crc.GetCurrentHashAsUInt32();
                list.Add(new ChecksumResult(info.Kind, computed == info.Checksum ? ChecksumStatus.Match : ChecksumStatus.Mismatch, info.Checksum, computed));
            }
            results = [.. list];
        }
        reporter.Finish();
        return results;
    }

    private ChecksumResult VerifyStreamChecksum(ref ProgressReporter reporter, ref long done, CancellationToken cancellationToken)
    {
        var hasher = new System.IO.Hashing.Crc32();
        long total = 0;
        foreach (var info in Header.Sections)
        {
            if (!info.IsPresent)
                continue;
            var section = GetSection(info.Kind)!;
            AppendCrc32(hasher, section.Pointer, section.Length, ref reporter, ref done, cancellationToken);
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

    private static void AppendCrc32(System.IO.Hashing.Crc32 crc, byte* data, long length, ref ProgressReporter reporter, ref long done, CancellationToken cancellationToken)
    {
        for (long at = 0; at < length; at += ChecksumChunk)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int n = (int)Math.Min(ChecksumChunk, length - at);
            crc.Append(new ReadOnlySpan<byte>(data + at, n));
            done += n;
            reporter.Report(done);
        }
    }
}

/// <summary>Set of sections, one bit per <see cref="SectionKind"/>.</summary>
[Flags]
internal enum SectionMask : uint
{
    None = 0,
    All = uint.MaxValue,
}

internal static class SectionMasks
{
    public static SectionMask Of(SectionKind kind) => (SectionMask)(1u << (int)kind);
}

/// <summary>One section decode in progress: a decoder, its input and the writer of the output.</summary>
internal sealed unsafe class SectionLoad(SectionKind kind, SectionWriter writer, ZLibDecoder? zlib, ZstandardDecoder? zstd, byte* source, long sourceLength, long expected) : IDisposable
{
    private long produced;

    public SectionKind Kind => kind;
    public SectionWriter Writer => writer;

    /// <summary>Compressed bytes read.</summary>
    public long Consumed { get; private set; }

    public bool IsDone { get; private set; }

    public void Step()
    {
        long position = Consumed;
        IsDone = zlib is not null
            ? Decompressor.Step(new ZLibStreamDecoder(zlib), source, sourceLength, writer, expected, ref position, ref produced)
            : Decompressor.Step(new ZstdStreamDecoder(zstd!), source, sourceLength, writer, expected, ref position, ref produced);
        Consumed = position;
    }

    /// <summary>Frees the decoder it owns and the writer; the shared zstd decoder stays with the file.</summary>
    public void Dispose()
    {
        zlib?.Dispose();
        writer.Dispose();
    }
}
