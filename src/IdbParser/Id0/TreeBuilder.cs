using System.Buffers;
using System.Buffers.Binary;

namespace IdbParser.Id0;

/// <summary>
/// Bulk-loads a B-tree from records in key order, one level at a time (spec: ID0 B-tree). Index
/// pages hold real records: a record that does not fit in the open page becomes the separator
/// between that page and the next one and moves up a level. Pages of a level get consecutive
/// numbers, leaves first, so the root is the last page. Records that move up are kept in a temp
/// file, so memory is a few pages per level whatever the record count.
/// </summary>
internal sealed class TreeBuilder : IDisposable
{
    /// <summary>Pages are closed at this share of their usable bytes, leaving room for inserts.</summary>
    private const int FillPercent = 85;

    private const int RecordsPerStep = 4096;

    private readonly BTree tree;
    private readonly PageFormat format;
    private readonly int pageSize;
    private readonly int capacity;
    private readonly int target;
    private readonly List<FileStream> separatorFiles = [];

    public TreeBuilder(BTree tree)
    {
        if (tree.Version == BTreeVersion.V15)
            throw new NotSupportedException("rebuilding a B-tree 1.5 is not supported");
        this.tree = tree;
        format = tree.Format;
        pageSize = tree.PageSize;
        capacity = pageSize - format.EntriesOffset - format.EntryOffsetPosition - 2;
        target = capacity * FillPercent / 100;
    }

    /// <summary>Pages per level from <see cref="Plan"/>, leaves first.</summary>
    public List<long> LevelPages { get; } = [];

    public long RecordCount { get; private set; }

    public uint PageCount => checked((uint)LevelPages.Sum());

    /// <summary>Plans and writes the tree in bounded steps; yields the share done.</summary>
    public IEnumerable<double> Build(IBufferWriter<byte> output)
    {
        double estimate = Math.Max(tree.RecordCount + (tree.Overlay?.Count ?? 0), 1);
        foreach (long records in Plan())
            yield return 0.5 * Math.Min(records / estimate, 1);
        foreach (long records in Write(output))
            yield return 0.5 + 0.5 * records / Math.Max(RecordCount, 1);
    }

    /// <summary>First pass: page counts per level and the separator records of every level.</summary>
    private IEnumerable<long> Plan()
    {
        long childBase = 1;
        var level = new LevelBuilder(this, 0, null, separatorOutput: CreateSeparatorFile());
        foreach (long records in level.AddRecords(tree))
            yield return records;
        RecordCount = level.ItemCount;
        level.Finish();
        while (true)
        {
            LevelPages.Add(level.PagesWritten);
            if (level.SeparatorsWritten == 0)
                break;
            var input = separatorFiles[^1];
            input.Position = 0;
            level = new LevelBuilder(this, childBase, null, CreateSeparatorFile());
            childBase += LevelPages[^1];
            foreach (long _ in level.AddSeparators(input))
                yield return RecordCount;
            level.Finish();
        }
    }

    /// <summary>Second pass: page 0 and every tree page in page number order.</summary>
    private IEnumerable<long> Write(IBufferWriter<byte> output)
    {
        var header = new BTreeHeader(tree.Version, 0, pageSize, PageCount, checked((uint)RecordCount), PageCount, tree.Header.Unknown);
        Id0Writer.WriteHeaderPage(header, output.GetSpan(pageSize)[..pageSize]);
        output.Advance(pageSize);

        var leaves = new LevelBuilder(this, 0, output, null);
        foreach (long records in leaves.AddRecords(tree))
            yield return records;
        if (leaves.ItemCount != RecordCount)
            throw new InvalidOperationException("ID0 records changed while the tree was written");
        leaves.Finish();
        long childBase = 1;
        for (int i = 1; i < LevelPages.Count; i++)
        {
            var level = new LevelBuilder(this, childBase, output, null);
            childBase += LevelPages[i - 1];
            var input = separatorFiles[i - 1];
            input.Position = 0;
            foreach (long _ in level.AddSeparators(input))
                yield return RecordCount;
            level.Finish();
            if (level.PagesWritten != LevelPages[i])
                throw new InvalidOperationException("ID0 level page counts differ between passes");
        }
    }

    public void Dispose()
    {
        foreach (var file in separatorFiles)
            file.Dispose();
    }

    private FileStream CreateSeparatorFile()
    {
        string path = Path.Combine(Path.GetTempPath(), $"idbparser-{Guid.NewGuid():N}.sep");
        var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1 << 16, FileOptions.DeleteOnClose);
        separatorFiles.Add(file);
        return file;
    }

    private int GetIndent(ReadOnlySpan<byte> previous, ReadOnlySpan<byte> key)
    {
        int indent = previous.CommonPrefixLength(key);
        return format.WideIndent ? indent : Math.Min(indent, byte.MaxValue);
    }

    // Entry slot plus record; leaf records store the key after the indent.
    private int GetItemSize(bool leaf, ReadOnlySpan<byte> previous, ReadOnlySpan<byte> key, int valueLength)
    {
        int keyLength = leaf ? key.Length - GetIndent(previous, key) : key.Length;
        return (leaf ? format.LeafEntrySize : format.IndexEntrySize) + format.RecordPrefix + 4 + keyLength + valueLength;
    }

    /// <summary>Records of one page in order, with full keys, and the page's preceding child.</summary>
    private sealed class PageItems
    {
        private byte[] arena = new byte[1 << 14];
        private int arenaUsed;
        private Item[] items = new Item[256];

        public int Count;
        public int Size;
        public uint Preceding;

        public ReadOnlySpan<byte> GetKey(int i) => arena.AsSpan(items[i].KeyOffset, items[i].KeyLength);

        public ReadOnlySpan<byte> GetValue(int i) => arena.AsSpan(items[i].KeyOffset + items[i].KeyLength, items[i].ValueLength);

        public uint GetChild(int i) => items[i].Child;

        public ReadOnlySpan<byte> LastKey => Count == 0 ? default : GetKey(Count - 1);

        public void Clear(uint preceding)
        {
            Count = 0;
            Size = 0;
            arenaUsed = 0;
            Preceding = preceding;
        }

        public void Add(ReadOnlySpan<byte> key, ReadOnlySpan<byte> value, uint child, int size)
        {
            int needed = arenaUsed + key.Length + value.Length;
            if (needed > arena.Length)
                Array.Resize(ref arena, Math.Max(needed, arena.Length * 2));
            if (Count == items.Length)
                Array.Resize(ref items, Count * 2);
            key.CopyTo(arena.AsSpan(arenaUsed));
            value.CopyTo(arena.AsSpan(arenaUsed + key.Length));
            items[Count++] = new Item(arenaUsed, key.Length, value.Length, child);
            arenaUsed += key.Length + value.Length;
            Size += size;
        }

        public void CopyTo(PageItems destination, int start, int end, Func<PageItems, int, int> getSize)
        {
            for (int i = start; i < end; i++)
                destination.Add(GetKey(i), GetValue(i), GetChild(i), getSize(this, i));
        }

        private readonly record struct Item(int KeyOffset, int KeyLength, int ValueLength, uint Child);
    }

    /// <summary>
    /// Builds one level. The last closed page and the separator after it are held back, so the
    /// final two pages can be merged or evened out when the last one ends up underfull.
    /// </summary>
    private sealed class LevelBuilder
    {
        private readonly TreeBuilder owner;
        private readonly bool leaf;
        private readonly long childBase;
        private readonly IBufferWriter<byte>? pageOutput;
        private readonly Stream? separatorOutput;
        private PageItems current = new();
        private PageItems previous = new();
        private readonly PageItems separator = new();
        private bool hasPrevious;
        private long itemCount;

        public LevelBuilder(TreeBuilder owner, long childBase, IBufferWriter<byte>? pageOutput, Stream? separatorOutput)
        {
            this.owner = owner;
            leaf = childBase == 0;
            this.childBase = childBase;
            this.pageOutput = pageOutput;
            this.separatorOutput = separatorOutput;
            current.Clear(leaf ? 0 : checked((uint)childBase));
        }

        public long PagesWritten { get; private set; }
        public long SeparatorsWritten { get; private set; }

        public long ItemCount => itemCount;

        /// <summary>Adds every merged record; yields the count added every few thousand records.</summary>
        public IEnumerable<long> AddRecords(BTree tree)
        {
            var cursor = tree.CreateCursor();
            for (bool valid = cursor.MoveFirst(); valid; valid = cursor.MoveNext())
            {
                Add(cursor.Key, cursor.Value);
                if (itemCount % RecordsPerStep == 0)
                    yield return itemCount;
            }
            yield return itemCount;
        }

        public IEnumerable<long> AddSeparators(Stream input)
        {
            var lengths = new byte[2];
            var buffer = new byte[owner.pageSize];
            while (input.Read(lengths) == 2)
            {
                int keyLength = BinaryPrimitives.ReadUInt16LittleEndian(lengths);
                input.ReadExactly(buffer, 0, keyLength + 2);
                int valueLength = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(keyLength));
                input.ReadExactly(buffer, keyLength, valueLength);
                Add(buffer.AsSpan(0, keyLength), buffer.AsSpan(keyLength, valueLength));
                if (itemCount % RecordsPerStep == 0)
                    yield return itemCount;
            }
        }

        private void Add(ReadOnlySpan<byte> key, ReadOnlySpan<byte> value)
        {
            // Item n of an index level sits between child pages n and n + 1 of the level below.
            uint child = leaf ? 0 : checked((uint)(childBase + itemCount + 1));
            itemCount++;
            int size = owner.GetItemSize(leaf, current.LastKey, key, value.Length);
            if (current.Count == 0 || current.Size + size <= owner.target)
            {
                if (current.Size + size > owner.capacity)
                    throw new InvalidDataException($"ID0 record of {key.Length} + {value.Length} bytes does not fit in a page");
                current.Add(key, value, child, size);
                return;
            }
            if (hasPrevious)
            {
                WritePage(previous);
                WriteSeparator(separator.GetKey(0), separator.GetValue(0));
            }
            (previous, current) = (current, previous);
            current.Clear(leaf ? 0 : child);
            separator.Clear(0);
            separator.Add(key, value, child, 0);
            hasPrevious = true;
        }

        public void Finish()
        {
            if (!hasPrevious)
            {
                WritePage(current);
                return;
            }
            if (current.Size * 2 >= owner.target)
            {
                WritePage(previous);
                WriteSeparator(separator.GetKey(0), separator.GetValue(0));
                WritePage(current);
                return;
            }

            // Last page underfull: one page if everything fits, else split the records evenly.
            var all = new PageItems();
            all.Clear(previous.Preceding);
            int Size(PageItems items, int i) => owner.GetItemSize(leaf, all.LastKey, items.GetKey(i), items.GetValue(i).Length);
            previous.CopyTo(all, 0, previous.Count, Size);
            separator.CopyTo(all, 0, 1, Size);
            current.CopyTo(all, 0, current.Count, Size);
            if (all.Size <= owner.target)
            {
                WritePage(all);
                return;
            }

            int split = FindSplit(all);
            var left = new PageItems();
            left.Clear(all.Preceding);
            all.CopyTo(left, 0, split, (items, i) => owner.GetItemSize(leaf, left.LastKey, items.GetKey(i), items.GetValue(i).Length));
            var right = new PageItems();
            right.Clear(leaf ? 0 : all.GetChild(split));
            all.CopyTo(right, split + 1, all.Count, (items, i) => owner.GetItemSize(leaf, right.LastKey, items.GetKey(i), items.GetValue(i).Length));
            WritePage(left);
            WriteSeparator(all.GetKey(split), all.GetValue(split));
            WritePage(right);
        }

        // Separator index giving the two pages closest in size, both within the page capacity.
        private int FindSplit(PageItems all)
        {
            int n = all.Count;
            var sizes = new int[n];
            for (int i = 0; i < n; i++)
                sizes[i] = owner.GetItemSize(leaf, i == 0 ? default : all.GetKey(i - 1), all.GetKey(i), all.GetValue(i).Length);
            int total = sizes.Sum();
            int best = -1, bestDifference = int.MaxValue, leftSize = 0;
            for (int s = 1; s < n - 1; s++)
            {
                leftSize += sizes[s - 1];
                int rightSize = total - leftSize - sizes[s] - sizes[s + 1]
                    + owner.GetItemSize(leaf, default, all.GetKey(s + 1), all.GetValue(s + 1).Length);
                if (leftSize > owner.capacity || rightSize > owner.capacity)
                    continue;
                int difference = Math.Abs(leftSize - rightSize);
                if (difference < bestDifference)
                {
                    best = s;
                    bestDifference = difference;
                }
            }
            if (best < 0)
                throw new InvalidOperationException("no split of the last ID0 pages fits");
            return best;
        }

        private void WritePage(PageItems items)
        {
            PagesWritten++;
            if (pageOutput is null)
                return;
            var page = pageOutput.GetSpan(owner.pageSize)[..owner.pageSize];
            var w = new PageWriter(page, owner.tree.Version, items.Preceding);
            for (int i = 0; i < items.Count; i++)
            {
                var key = items.GetKey(i);
                int indent = leaf && i > 0 ? owner.GetIndent(items.GetKey(i - 1), key) : 0;
                if (!w.TryAdd(items.GetChild(i), indent, 0, key[indent..], items.GetValue(i)))
                    throw new InvalidOperationException("planned ID0 page does not fit");
            }
            w.ComputeRuns();
            w.Finish(0, default);
            pageOutput.Advance(owner.pageSize);
        }

        private void WriteSeparator(ReadOnlySpan<byte> key, ReadOnlySpan<byte> value)
        {
            SeparatorsWritten++;
            if (separatorOutput is null)
                return;
            Span<byte> length = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16LittleEndian(length, checked((ushort)key.Length));
            separatorOutput.Write(length);
            separatorOutput.Write(key);
            BinaryPrimitives.WriteUInt16LittleEndian(length, checked((ushort)value.Length));
            separatorOutput.Write(length);
            separatorOutput.Write(value);
        }
    }
}
