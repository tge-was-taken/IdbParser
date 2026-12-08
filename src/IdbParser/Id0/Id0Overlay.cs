namespace IdbParser.Id0;

/// <summary>
/// Pending ID0 changes over the stored B-tree: sorted keys, each with a new value or a delete
/// mark. Reads through the tree see the merged result. Not safe to change while other threads read.
/// </summary>
public sealed class Id0Overlay
{
    /// <summary>Longest key and value IDA stores (spec: ID0 B-tree, Free pages, limits).</summary>
    public const int MaxKeyLength = 512;

    public const int MaxValueLength = 1024;

    private const int BlockCapacity = 256;

    private readonly List<Block> blocks = [];

    internal Id0Overlay()
    {
    }

    /// <summary>Changed keys, deletes included.</summary>
    public int Count { get; private set; }

    /// <summary>Changes on every set or delete; cursors use it to detect edits made while they are open.</summary>
    internal int Version { get; private set; }

    public void Set(ReadOnlySpan<byte> key, ReadOnlySpan<byte> value)
    {
        if (value.Length > MaxValueLength)
            throw new ArgumentException($"value is {value.Length} bytes, the limit is {MaxValueLength}", nameof(value));
        Store(key, value.ToArray());
    }

    /// <summary>Marks <paramref name="key"/> deleted; a key only in the overlay is deleted too.</summary>
    public void Delete(ReadOnlySpan<byte> key) => Store(key, null);

    /// <summary>Whether the overlay has an entry for <paramref name="key"/>; <paramref name="value"/> is null for a delete.</summary>
    public bool TryGetEntry(ReadOnlySpan<byte> key, out byte[]? value)
    {
        var position = FindLowerBound(key);
        if (position.IsValid)
        {
            var entry = GetEntry(position);
            if (entry.Key.AsSpan().SequenceEqual(key))
            {
                value = entry.Value;
                return true;
            }
        }
        value = null;
        return false;
    }

    /// <summary>Entries in key order.</summary>
    public IEnumerable<KeyValuePair<byte[], byte[]?>> GetEntries()
    {
        int version = Version;
        foreach (var block in blocks)
        {
            for (int i = 0; i < block.Count; i++)
            {
                if (version != Version)
                    throw new InvalidOperationException("overlay changed during enumeration");
                yield return new(block.Entries[i].Key, block.Entries[i].Value);
            }
        }
    }

    private void Store(ReadOnlySpan<byte> key, byte[]? value)
    {
        if (key.IsEmpty || key.Length > MaxKeyLength)
            throw new ArgumentException($"key is {key.Length} bytes, it must be 1 to {MaxKeyLength}", nameof(key));
        Version++;
        int b = 0;
        if (blocks.Count == 0)
            blocks.Add(new Block());
        else
            b = Math.Min(FindBlock(key), blocks.Count - 1);
        var block = blocks[b];
        int i = block.FindLowerBound(key);
        if (i < block.Count && block.Entries[i].Key.AsSpan().SequenceEqual(key))
        {
            block.Entries[i].Value = value;
            return;
        }
        if (block.Count == BlockCapacity)
        {
            var right = block.Split();
            blocks.Insert(b + 1, right);
            if (i > block.Count)
            {
                i -= block.Count;
                block = right;
            }
        }
        block.Insert(i, new Entry(key.ToArray(), value));
        Count++;
    }

    // First block whose last key is >= key; blocks.Count when every key is smaller.
    private int FindBlock(ReadOnlySpan<byte> key)
    {
        int lo = 0, hi = blocks.Count;
        while (lo < hi)
        {
            int mid = (int)((uint)(lo + hi) >> 1);
            if (blocks[mid].LastKey.SequenceCompareTo(key) < 0)
                lo = mid + 1;
            else
                hi = mid;
        }
        return lo;
    }

    internal OverlayPosition FindLowerBound(ReadOnlySpan<byte> key)
    {
        int b = FindBlock(key);
        if (b == blocks.Count)
            return OverlayPosition.None;
        return new OverlayPosition(b, blocks[b].FindLowerBound(key));
    }

    /// <summary>First entry with a key greater than <paramref name="key"/>.</summary>
    internal OverlayPosition FindUpperBound(ReadOnlySpan<byte> key)
    {
        var position = FindLowerBound(key);
        if (position.IsValid && GetEntry(position).Key.AsSpan().SequenceEqual(key))
            position = GetNext(position);
        return position;
    }

    /// <summary>Last entry with a key less than <paramref name="key"/>.</summary>
    internal OverlayPosition FindLess(ReadOnlySpan<byte> key)
    {
        var position = FindLowerBound(key);
        return position.IsValid ? GetPrevious(position) : GetLast();
    }

    /// <summary>Last entry with a key less than or equal to <paramref name="key"/>.</summary>
    internal OverlayPosition FindLessOrEqual(ReadOnlySpan<byte> key)
    {
        var position = FindUpperBound(key);
        return position.IsValid ? GetPrevious(position) : GetLast();
    }

    internal OverlayPosition GetFirst() => Count == 0 ? OverlayPosition.None : new OverlayPosition(0, 0);

    internal OverlayPosition GetLast() => Count == 0 ? OverlayPosition.None : new OverlayPosition(blocks.Count - 1, blocks[^1].Count - 1);

    internal OverlayPosition GetNext(OverlayPosition position)
    {
        if (position.Index + 1 < blocks[position.Block].Count)
            return new OverlayPosition(position.Block, position.Index + 1);
        return position.Block + 1 < blocks.Count ? new OverlayPosition(position.Block + 1, 0) : OverlayPosition.None;
    }

    internal OverlayPosition GetPrevious(OverlayPosition position)
    {
        if (position.Index > 0)
            return new OverlayPosition(position.Block, position.Index - 1);
        return position.Block > 0 ? new OverlayPosition(position.Block - 1, blocks[position.Block - 1].Count - 1) : OverlayPosition.None;
    }

    internal Entry GetEntry(OverlayPosition position) => blocks[position.Block].Entries[position.Index];

    internal struct Entry(byte[] key, byte[]? value)
    {
        public readonly byte[] Key = key;
        public byte[]? Value = value;
    }

    private sealed class Block
    {
        public Entry[] Entries = new Entry[BlockCapacity];
        public int Count;

        public ReadOnlySpan<byte> LastKey => Entries[Count - 1].Key;

        public int FindLowerBound(ReadOnlySpan<byte> key)
        {
            int lo = 0, hi = Count;
            while (lo < hi)
            {
                int mid = (int)((uint)(lo + hi) >> 1);
                if (Entries[mid].Key.AsSpan().SequenceCompareTo(key) < 0)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            return lo;
        }

        public void Insert(int index, Entry entry)
        {
            Array.Copy(Entries, index, Entries, index + 1, Count - index);
            Entries[index] = entry;
            Count++;
        }

        /// <summary>Moves the upper half into a new block.</summary>
        public Block Split()
        {
            var right = new Block();
            int half = Count / 2;
            Array.Copy(Entries, half, right.Entries, 0, Count - half);
            Array.Clear(Entries, half, Count - half);
            right.Count = Count - half;
            Count = half;
            return right;
        }
    }
}

/// <summary>Entry position in an <see cref="Id0Overlay"/>; invalid after the overlay changes.</summary>
internal readonly record struct OverlayPosition(int Block, int Index)
{
    public static OverlayPosition None => new(-1, 0);

    public bool IsValid => Block >= 0;
}
