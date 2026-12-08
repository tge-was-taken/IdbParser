namespace IdbParser.Id0;

public readonly ref struct BTreeRecord(ReadOnlySpan<byte> key, ReadOnlySpan<byte> value)
{
    public ReadOnlySpan<byte> Key { get; } = key;
    public ReadOnlySpan<byte> Value { get; } = value;
}

/// <summary>Forward scan over a key range. Uses a pooled cursor; dispose it (foreach does) to return it.</summary>
public ref struct BTreeRangeEnumerator
{
    internal enum RangeKind : byte
    {
        All,
        Prefix,
        Range,
    }

    private readonly BTree tree;
    private readonly ReadOnlySpan<byte> start;
    private readonly ReadOnlySpan<byte> end;
    private readonly RangeKind kind;
    private BTreeCursor? cursor;
    private bool started;

    internal BTreeRangeEnumerator(BTree tree, ReadOnlySpan<byte> start, ReadOnlySpan<byte> end, RangeKind kind)
    {
        this.tree = tree;
        this.start = start;
        this.end = end;
        this.kind = kind;
    }

    public readonly BTreeRangeEnumerator GetEnumerator() => this;

    public readonly BTreeRecord Current => new(cursor!.Key, cursor.Value);

    public bool MoveNext()
    {
        bool valid;
        if (!started)
        {
            started = true;
            cursor = tree.RentCursor();
            valid = kind == RangeKind.All ? cursor.MoveFirst() : cursor.Seek(start);
        }
        else
        {
            if (cursor is null)
                return false;
            valid = cursor.MoveNext();
        }

        if (valid)
        {
            valid = kind switch
            {
                RangeKind.Prefix => cursor.Key.StartsWith(start),
                RangeKind.Range => cursor.Key.SequenceCompareTo(end) < 0,
                _ => true,
            };
        }
        if (!valid)
            Dispose();
        return valid;
    }

    public void Dispose()
    {
        if (cursor is null)
            return;
        tree.ReturnCursor(cursor);
        cursor = null;
    }
}
