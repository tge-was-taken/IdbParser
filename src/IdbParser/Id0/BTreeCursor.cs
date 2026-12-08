namespace IdbParser.Id0;

/// <summary>
/// Position in the B-tree with forward and backward movement. Reuse one cursor for many seeks;
/// moving allocates nothing. <see cref="Key"/> and <see cref="Value"/> change on every move.
/// </summary>
public sealed unsafe class BTreeCursor
{
    private readonly BTree tree;

    // Path from the root. Ancestors hold the child slot taken (0 = preceding page, n = child of
    // entry n - 1); the top frame holds the current entry index.
    private readonly uint[] pages = new uint[BTree.MaxDepth];
    private readonly int[] positions = new int[BTree.MaxDepth];
    private int depth = -1;
    private bool atLeaf;

    // Leaf keys are rebuilt here from their prefix compressed form.
    private readonly byte[] keyBuffer = new byte[BTree.MaxKeyLength];
    private int keyLength;

    private byte* currentPage;
    private int indexKeyStart;
    private int indexKeyLength;
    private int valueStart;
    private int valueLength;

    internal BTreeCursor(BTree tree) => this.tree = tree;

    public bool IsValid => depth >= 0;

    public ReadOnlySpan<byte> Key
    {
        get
        {
            ThrowIfInvalid();
            return atLeaf ? keyBuffer.AsSpan(0, keyLength) : new ReadOnlySpan<byte>(currentPage + indexKeyStart, indexKeyLength);
        }
    }

    public ReadOnlySpan<byte> Value
    {
        get
        {
            ThrowIfInvalid();
            return new ReadOnlySpan<byte>(currentPage + valueStart, valueLength);
        }
    }

    public void Reset()
    {
        depth = -1;
        atLeaf = false;
    }

    public bool MoveFirst()
    {
        Reset();
        return tree.RootPage != 0 && DescendLeftmost(tree.RootPage, 0);
    }

    public bool MoveLast()
    {
        Reset();
        return tree.RootPage != 0 && DescendRightmost(tree.RootPage, 0);
    }

    public bool Seek(ReadOnlySpan<byte> key, SeekMode mode = SeekMode.GreaterOrEqual)
    {
        bool found = SeekLowerBound(key, out bool exact);
        switch (mode)
        {
            case SeekMode.Equal:
                if (found && exact)
                    return true;
                Reset();
                return false;
            case SeekMode.GreaterOrEqual:
                return found;
            case SeekMode.Greater:
                return found && (!exact || MoveNext());
            case SeekMode.LessOrEqual:
                return found ? exact || MovePrev() : MoveLast();
            case SeekMode.Less:
                return found ? MovePrev() : MoveLast();
            default:
                throw new ArgumentOutOfRangeException(nameof(mode));
        }
    }

    public bool MoveNext()
    {
        if (depth < 0)
            return false;
        var page = tree.GetPage(pages[depth]);
        int pos = positions[depth];
        if (!atLeaf)
        {
            positions[depth] = pos + 1;
            return DescendLeftmost(page.GetChildOfSlot(pos + 1), depth + 1);
        }
        if (pos + 1 < page.Count)
        {
            positions[depth] = pos + 1;
            SetLeafEntry(page, pos + 1, keyLength);
            return true;
        }
        return AscendForward();
    }

    public bool MovePrev()
    {
        if (depth < 0)
            return false;
        var page = tree.GetPage(pages[depth]);
        int pos = positions[depth];
        if (!atLeaf)
            return DescendRightmost(page.GetChildOfSlot(pos), depth + 1);
        if (pos > 0)
        {
            positions[depth] = pos - 1;
            RebuildPreviousLeafKey(page, pos);
            return true;
        }
        return AscendBackward();
    }

    /// <summary>Positions on the first key &gt;= <paramref name="key"/>; false when there is none.</summary>
    private bool SeekLowerBound(ReadOnlySpan<byte> key, out bool exact)
    {
        Reset();
        exact = false;
        uint pageNumber = tree.RootPage;
        if (pageNumber == 0)
            return false;

        for (int d = 0; d < BTree.MaxDepth; d++)
        {
            var page = tree.GetPage(pageNumber);
            pages[d] = pageNumber;
            depth = d;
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
                        SetIndexEntry(page, mid);
                        exact = true;
                        return true;
                    }
                }
                positions[d] = lo;
                pageNumber = page.GetChildOfSlot(lo);
                continue;
            }

            if (page.Count == 0)
                return EmptyLeaf(page);
            atLeaf = true;
            keyLength = 0;
            for (int i = 0; i < page.Count; i++)
            {
                SetLeafEntry(page, i, keyLength);
                positions[d] = i;
                int cmp = keyBuffer.AsSpan(0, keyLength).SequenceCompareTo(key);
                if (cmp >= 0)
                {
                    exact = cmp == 0;
                    return true;
                }
            }
            return AscendForward();
        }
        Page.ThrowCorrupt(pageNumber, "tree deeper than the depth limit");
        return false;
    }

    private bool DescendLeftmost(uint pageNumber, int d)
    {
        for (; d < BTree.MaxDepth; d++)
        {
            var page = tree.GetPage(pageNumber);
            pages[d] = pageNumber;
            depth = d;
            positions[d] = 0;
            if (page.IsLeaf)
            {
                if (page.Count == 0)
                    return EmptyLeaf(page);
                atLeaf = true;
                SetLeafEntry(page, 0, 0);
                return true;
            }
            pageNumber = page.Preceding;
        }
        Page.ThrowCorrupt(pageNumber, "tree deeper than the depth limit");
        return false;
    }

    private bool DescendRightmost(uint pageNumber, int d)
    {
        for (; d < BTree.MaxDepth; d++)
        {
            var page = tree.GetPage(pageNumber);
            pages[d] = pageNumber;
            depth = d;
            if (page.IsLeaf)
            {
                if (page.Count == 0)
                    return EmptyLeaf(page);
                atLeaf = true;
                keyLength = 0;
                for (int i = 0; i < page.Count; i++)
                    SetLeafEntry(page, i, keyLength);
                positions[d] = page.Count - 1;
                return true;
            }
            positions[d] = page.Count;
            pageNumber = page.GetChildOfSlot(page.Count);
        }
        Page.ThrowCorrupt(pageNumber, "tree deeper than the depth limit");
        return false;
    }

    private bool AscendForward()
    {
        while (depth > 0)
        {
            depth--;
            var page = tree.GetPage(pages[depth]);
            int slot = positions[depth];
            if (slot < page.Count)
            {
                SetIndexEntry(page, slot);
                return true;
            }
        }
        Reset();
        return false;
    }

    private bool AscendBackward()
    {
        while (depth > 0)
        {
            depth--;
            var page = tree.GetPage(pages[depth]);
            int slot = positions[depth];
            if (slot > 0)
            {
                SetIndexEntry(page, slot - 1);
                return true;
            }
        }
        Reset();
        return false;
    }

    private bool EmptyLeaf(in Page page)
    {
        if (depth != 0)
            Page.ThrowCorrupt(page.Number, "empty leaf below the root");
        Reset();
        return false;
    }

    private void SetIndexEntry(in Page page, int entry)
    {
        atLeaf = false;
        positions[depth] = entry;
        page.GetRecord(entry, out indexKeyStart, out indexKeyLength, out valueStart, out valueLength);
        currentPage = tree.GetPagePointer(page.Number);
    }

    private void SetLeafEntry(in Page page, int entry, int previousLength)
    {
        keyLength = BTree.ApplyLeafEntry(page, entry, keyBuffer, previousLength, out valueStart, out valueLength);
        currentPage = tree.GetPagePointer(page.Number);
    }

    // The buffer holds the key of entry `entry`. Bytes below that entry's indent are shared with
    // the previous key; the rest come from stored suffixes, walking back until all are known.
    private void RebuildPreviousLeafKey(in Page page, int entry)
    {
        int known = page.GetIndent(entry);
        int target = entry - 1;
        page.GetRecord(target, out _, out int suffixLength, out valueStart, out valueLength);
        int targetLength = page.GetIndent(target) + suffixLength;
        if (targetLength > keyBuffer.Length || known > keyLength)
            Page.ThrowCorrupt(page.Number, "bad leaf key length");

        int hi = targetLength;
        for (int j = target; hi > known; j--)
        {
            if (j < 0)
                Page.ThrowCorrupt(page.Number, "leaf key prefix missing");
            int start = page.GetIndent(j);
            if (start >= hi)
                continue;
            page.GetRecord(j, out int keyStart, out int length, out _, out _);
            int from = Math.Max(start, known);
            if (hi - start > length)
                Page.ThrowCorrupt(page.Number, "leaf key shorter than a later indent");
            page.Data.Slice(keyStart + (from - start), hi - from).CopyTo(keyBuffer.AsSpan(from));
            hi = from;
        }
        keyLength = targetLength;
        currentPage = tree.GetPagePointer(page.Number);
    }

    private void ThrowIfInvalid()
    {
        if (depth < 0)
            throw new InvalidOperationException("cursor is not on a record");
    }
}
