using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace IdbParser.Id0;

public enum SeekMode : byte
{
    Equal,
    GreaterOrEqual,
    Greater,
    LessOrEqual,
    Less,
}

/// <summary>Page counts and record counts from a walk over every tree page.</summary>
public readonly record struct BTreeStats(int Depth, long IndexPages, long LeafPages, long IndexRecords, long LeafRecords)
{
    public long Records => IndexRecords + LeafRecords;
}

/// <summary>
/// Read-only view of the ID0 B-tree. Keys sort as unsigned bytes. Spans returned by lookups
/// and cursors point into section memory and stay valid while the <see cref="IdbFile"/> is open.
/// </summary>
public sealed unsafe class BTree
{
    /// <summary>Largest full key a cursor can rebuild; the format limit is 512 bytes.</summary>
    public const int MaxKeyLength = 1024;

    internal const int MaxDepth = 32;

    // Linux maps up to 64 KiB of cached file pages around each page fault, so the resident set grows
    // by 64 KiB blocks. Counting the distinct blocks entered estimates it.
    private const int FaultAroundShift = 16;

    private readonly Section section;
    private readonly PageFormat format;
    private readonly long sectionPages;
    private ulong[]? touchedBlocks;
    private long blocksReleaseCount;
    private BTreeCursor? cachedCursor;
    private Id0Overlay? overlay;

    internal BTree(Section section)
    {
        this.section = section;
        var head = section.GetSpan(0, (int)Math.Min(section.Length, 0x40));
        if (head.Length >= 0x19 && head.Slice(0x13, 6).SequenceEqual("B-tree"u8))
            Version = head.Slice(0x13).StartsWith("B-tree v 1.6"u8) ? BTreeVersion.V16 : BTreeVersion.V20;
        else if (head.Length >= 0x19 && head.Slice(0x0D, 12).SequenceEqual("B-tree v 1.5"u8))
            Version = BTreeVersion.V15;
        else
            throw new InvalidDataException("ID0 has no B-tree magic");

        if (Version == BTreeVersion.V20 && !head.Slice(0x13).StartsWith("B-tree v2"u8))
            throw new NotSupportedException("unknown ID0 B-tree version");

        if (Version == BTreeVersion.V15)
        {
            FirstFreePage = BinaryPrimitives.ReadUInt16LittleEndian(head);
            PageSize = BinaryPrimitives.ReadUInt16LittleEndian(head[0x02..]);
            RootPage = BinaryPrimitives.ReadUInt16LittleEndian(head[0x04..]);
            RecordCount = BinaryPrimitives.ReadUInt32LittleEndian(head[0x06..]);
            PageCount = BinaryPrimitives.ReadUInt16LittleEndian(head[0x0A..]);
        }
        else
        {
            FirstFreePage = BinaryPrimitives.ReadUInt32LittleEndian(head);
            PageSize = BinaryPrimitives.ReadUInt16LittleEndian(head[0x04..]);
            RootPage = BinaryPrimitives.ReadUInt32LittleEndian(head[0x06..]);
            RecordCount = BinaryPrimitives.ReadUInt32LittleEndian(head[0x0A..]);
            PageCount = BinaryPrimitives.ReadUInt32LittleEndian(head[0x0E..]);
        }

        if (PageSize < 0x40)
            throw new InvalidDataException($"ID0 page size {PageSize} is too small");
        format = PageFormat.Get(Version);
        sectionPages = section.Length / PageSize;
        if (RootPage != 0 && RootPage >= sectionPages)
            throw new InvalidDataException("ID0 root page outside the section");
    }

    public BTreeVersion Version { get; }
    public int PageSize { get; }
    public uint RootPage { get; }

    /// <summary>Record count from the tree header.</summary>
    public uint RecordCount { get; }

    /// <summary>Pages in use from the tree header, excluding page 0.</summary>
    public uint PageCount { get; }

    public uint FirstFreePage { get; }

    /// <summary>Pending changes that lookups and cursors merge with the stored records; null until edits start.</summary>
    public Id0Overlay? Overlay => overlay;

    public Id0Overlay GetOrCreateOverlay() => overlay ??= new Id0Overlay();

    /// <summary>Pages that fit in the section, including page 0 and free pages.</summary>
    public long SectionPageCount => sectionPages;

    internal PageFormat Format => format;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal Page GetPage(uint number)
    {
        if (number == 0 || number >= sectionPages)
            Page.ThrowCorrupt(number, "page number outside the section");
        return new Page(new ReadOnlySpan<byte>(section.Pointer + (long)number * PageSize, PageSize), format, number);
    }

    /// <summary><see cref="GetPage"/> for a page the caller moves to; counts it toward the next release of mapped pages.</summary>
    internal Page EnterPage(uint number)
    {
        if (section.CanRelease)
            CountBlock(((long)section.Pointer + (long)number * PageSize >> FaultAroundShift) - ((long)section.Pointer >> FaultAroundShift));
        return GetPage(number);
    }

    // Each block counts once until the mapping is next released. Concurrent readers may lose a bit
    // or count a block twice; that only shifts when the release happens.
    private void CountBlock(long block)
    {
        var blocks = touchedBlocks ??= new ulong[(int)((section.Length >> FaultAroundShift) / 64 + 2)];
        long releases = section.ReleaseCount;
        if (releases != blocksReleaseCount)
        {
            Array.Clear(blocks);
            blocksReleaseCount = releases;
        }
        ref ulong word = ref blocks[(int)(block >> 6)];
        ulong bit = 1UL << (int)(block & 63);
        if ((word & bit) != 0)
            return;
        word |= bit;
        section.CountRead(1 << FaultAroundShift);
    }

    internal byte* GetPagePointer(uint number) => section.Pointer + (long)number * PageSize;

    /// <summary>Stored bytes of any page, page 0 included.</summary>
    internal ReadOnlySpan<byte> GetPageBytes(uint number)
    {
        if (number >= sectionPages)
            Page.ThrowCorrupt(number, "page number outside the section");
        return new ReadOnlySpan<byte>(GetPagePointer(number), PageSize);
    }

    /// <summary>Page 0 fields as stored.</summary>
    public BTreeHeader Header => new(Version, FirstFreePage, PageSize, RootPage, RecordCount, PageCount,
        section.GetSpan(Id0Writer.GetMagicOffset(Version) - 1, 1)[0]);

    public bool ContainsKey(scoped ReadOnlySpan<byte> key) => TryGetValue(key, out _);

    /// <summary>Point lookup without a cursor; allocates nothing.</summary>
    public bool TryGetValue(scoped ReadOnlySpan<byte> key, out ReadOnlySpan<byte> value)
    {
        if (overlay is not null && overlay.TryGetEntry(key, out byte[]? changed))
        {
            value = changed;
            return changed is not null;
        }
        return TryGetStoredValue(key, out value);
    }

    /// <summary>Point lookup in the stored records only.</summary>
    public bool TryGetStoredValue(scoped ReadOnlySpan<byte> key, out ReadOnlySpan<byte> value)
    {
        value = default;
        uint pageNumber = RootPage;
        if (pageNumber == 0)
            return false;

        for (int depth = 0; depth < MaxDepth; depth++)
        {
            var page = EnterPage(pageNumber);
            if (!page.IsLeaf)
            {
                int lo = 0, hi = page.Count;
                while (lo < hi)
                {
                    int mid = (int)((uint)(lo + hi) >> 1);
                    int cmp = page.GetStoredKey(mid).SequenceCompareTo(key);
                    if (cmp < 0)
                        lo = mid + 1;
                    else if (cmp > 0)
                        hi = mid;
                    else
                    {
                        value = page.GetValue(mid);
                        return true;
                    }
                }
                pageNumber = page.GetChildOfSlot(lo);
                continue;
            }

            int entry = FindInLeaf(page, 0, key, 0, out _, out bool exact);
            if (exact)
                value = page.GetValue(entry);
            return exact;
        }
        Page.ThrowCorrupt(pageNumber, "tree deeper than the depth limit");
        return false;
    }

    /// <summary>
    /// First leaf entry at or after <paramref name="entry"/> whose key is &gt;= <paramref name="key"/>, or the
    /// entry count. <paramref name="match"/> is the common prefix length of <paramref name="key"/> and the key
    /// before <paramref name="entry"/>, which must be smaller. Only stored suffixes are compared: an entry whose
    /// indent is longer than the match shares the previous key's smaller byte at that position, so it is skipped.
    /// The found key is <paramref name="key"/>[..<paramref name="indent"/>] followed by its stored suffix.
    /// </summary>
    internal static int FindInLeaf(in Page page, int entry, scoped ReadOnlySpan<byte> key, int match, out int indent, out bool exact)
    {
        exact = false;
        var data = page.Data;
        for (; (entry = page.SkipLongerIndents(entry, match)) < page.Count; entry++)
        {
            indent = page.GetIndent(entry);
            page.GetRecord(entry, out int keyStart, out int suffixLength, out _, out _);
            var suffix = data.Slice(keyStart, suffixLength);
            var rest = key[indent..];
            int common = suffix.CommonPrefixLength(rest);
            if (common == rest.Length)
            {
                exact = common == suffix.Length;
                return entry;
            }
            if (common < suffix.Length && suffix[common] > rest[common])
                return entry;
            match = indent + common;
        }
        indent = 0;
        return entry;
    }

    /// <summary>Rebuilds the key of leaf entry <paramref name="entry"/> in <paramref name="keyBuffer"/>, which holds the previous key.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static int ApplyLeafEntry(in Page page, int entry, Span<byte> keyBuffer, int previousLength, out int valueStart, out int valueLength)
    {
        int indent = page.GetIndent(entry);
        page.GetRecord(entry, out int keyStart, out int suffixLength, out valueStart, out valueLength);
        if (indent > previousLength)
            Page.ThrowCorrupt(page.Number, "leaf indent longer than the previous key");
        int length = indent + suffixLength;
        if (length > keyBuffer.Length)
            Page.ThrowCorrupt(page.Number, "key longer than the key limit");
        page.Data.Slice(keyStart, suffixLength).CopyTo(keyBuffer[indent..]);
        return length;
    }

    /// <summary>Every page of the section with its kind, page 0 included.</summary>
    public PageEnumerator EnumeratePages() => new(this, GetFreePageList());

    /// <summary>Pages listed in the free-page directory, the directory page itself not counted.</summary>
    public int FreePageCount => GetFreePageList().Length;

    internal ReadOnlySpan<uint> GetFreePageList()
    {
        if (FirstFreePage == 0 || !format.HasFreeDirectory)
            return [];
        if (FirstFreePage >= sectionPages)
            throw new InvalidDataException("ID0 free-page directory outside the section");
        return PageEnumerator.GetFreePageList(new ReadOnlySpan<byte>(GetPagePointer(FirstFreePage), PageSize));
    }

    public BTreeCursor CreateCursor() => new(this);

    internal BTreeCursor RentCursor() => Interlocked.Exchange(ref cachedCursor, null) ?? new BTreeCursor(this);

    internal void ReturnCursor(BTreeCursor cursor)
    {
        cursor.Reset();
        Volatile.Write(ref cachedCursor, cursor);
    }

    /// <summary>All records in ascending key order.</summary>
    public BTreeRangeEnumerator EnumerateAll() => new(this, [], [], BTreeRangeEnumerator.RangeKind.All);

    /// <summary>Records whose key starts with <paramref name="prefix"/>.</summary>
    public BTreeRangeEnumerator EnumeratePrefix(ReadOnlySpan<byte> prefix) => new(this, prefix, [], BTreeRangeEnumerator.RangeKind.Prefix);

    /// <summary>Records with <paramref name="start"/> &lt;= key &lt; <paramref name="end"/>.</summary>
    public BTreeRangeEnumerator EnumerateRange(ReadOnlySpan<byte> start, ReadOnlySpan<byte> end) => new(this, start, end, BTreeRangeEnumerator.RangeKind.Range);

    /// <summary>Walks every page reachable from the root; reads page headers only.</summary>
    public BTreeStats ComputeStats(IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (RootPage == 0)
            return default;
        var reporter = new ProgressReporter(progress, IdbStage.Scan, PageCount);
        long visited = 0;
        long indexPages = 0, leafPages = 0, indexRecords = 0, leafRecords = 0;
        int maxDepth = 0;
        // Level by level in page number order, so each mapped block is read once between releases.
        var level = new List<uint> { RootPage };
        var next = new List<uint>();
        while (level.Count > 0)
        {
            if (++maxDepth > MaxDepth)
                Page.ThrowCorrupt(level[0], "tree deeper than the depth limit");
            level.Sort();
            foreach (uint number in level)
            {
                if (++visited % 1024 == 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    reporter.Report(visited);
                }
                var page = EnterPage(number);
                if (page.IsLeaf)
                {
                    leafPages++;
                    leafRecords += page.Count;
                    continue;
                }
                indexPages++;
                indexRecords += page.Count;
                if (next.Count + page.Count + 1 > sectionPages)
                    Page.ThrowCorrupt(number, "more child pages than the section holds");
                for (int slot = 0; slot <= page.Count; slot++)
                    next.Add(page.GetChildOfSlot(slot));
            }
            (level, next) = (next, level);
            next.Clear();
        }
        reporter.Finish();
        return new BTreeStats(maxDepth, indexPages, leafPages, indexRecords, leafRecords);
    }
}
