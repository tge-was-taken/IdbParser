using System.Runtime.CompilerServices;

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

    // Merged reads keep their state in a separate object so a cursor without edits stays the same size.
    private bool onOverlay;
    private MergeState? merge;

    internal BTreeCursor(BTree tree) => this.tree = tree;

    public bool IsValid => depth >= 0 || onOverlay;

    public ReadOnlySpan<byte> Key
    {
        get
        {
            if (onOverlay)
                return merge!.Key;
            ThrowIfInvalid();
            return StoredKey;
        }
    }

    public ReadOnlySpan<byte> Value
    {
        get
        {
            if (onOverlay)
                return merge!.Value;
            ThrowIfInvalid();
            return new ReadOnlySpan<byte>(currentPage + valueStart, valueLength);
        }
    }

    private ReadOnlySpan<byte> StoredKey =>
        atLeaf ? keyBuffer.AsSpan(0, keyLength) : new ReadOnlySpan<byte>(currentPage + indexKeyStart, indexKeyLength);

    public void Reset()
    {
        ResetStored();
        onOverlay = false;
        merge?.Clear();
    }

    public bool MoveFirst()
    {
        if (tree.Overlay is { } overlay)
        {
            StartMerge(overlay, forwardScan: true);
            StoredMoveFirst();
            merge.Position = overlay.GetFirst();
            return SettleForward(overlay);
        }
        Reset();
        return StoredMoveFirst();
    }

    public bool MoveLast()
    {
        if (tree.Overlay is { } overlay)
        {
            StartMerge(overlay, forwardScan: false);
            StoredMoveLast();
            merge.Position = overlay.GetLast();
            return SettleBackward(overlay);
        }
        Reset();
        return StoredMoveLast();
    }

    public bool Seek(ReadOnlySpan<byte> key, SeekMode mode = SeekMode.GreaterOrEqual)
    {
        if (tree.Overlay is { } overlay)
            return MergedSeek(overlay, key, mode);
        Reset();
        return StoredSeek(key, mode);
    }

    public bool MoveNext()
    {
        if (tree.Overlay is { } overlay)
            return MergedMoveNext(overlay);
        return StoredMoveNext();
    }

    public bool MovePrev()
    {
        if (tree.Overlay is { } overlay)
            return MergedMovePrev(overlay);
        return StoredMovePrev();
    }

    [System.Diagnostics.CodeAnalysis.MemberNotNull(nameof(merge))]
    private void StartMerge(Id0Overlay overlay, bool forwardScan)
    {
        Reset();
        merge ??= new MergeState();
        merge.Active = true;
        merge.Forward = forwardScan;
        merge.Version = overlay.Version;
    }

    private bool MergedSeek(Id0Overlay overlay, ReadOnlySpan<byte> key, SeekMode mode)
    {
        bool forwardScan = mode is SeekMode.Equal or SeekMode.GreaterOrEqual or SeekMode.Greater;
        StartMerge(overlay, forwardScan);
        switch (mode)
        {
            case SeekMode.Equal:
            case SeekMode.GreaterOrEqual:
                StoredSeek(key, SeekMode.GreaterOrEqual);
                merge.Position = overlay.FindLowerBound(key);
                break;
            case SeekMode.Greater:
                StoredSeek(key, SeekMode.Greater);
                merge.Position = overlay.FindUpperBound(key);
                break;
            case SeekMode.LessOrEqual:
                StoredSeek(key, SeekMode.LessOrEqual);
                merge.Position = overlay.FindLessOrEqual(key);
                break;
            case SeekMode.Less:
                StoredSeek(key, SeekMode.Less);
                merge.Position = overlay.FindLess(key);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(mode));
        }
        bool found = forwardScan ? SettleForward(overlay) : SettleBackward(overlay);
        if (mode == SeekMode.Equal && found && !Key.SequenceEqual(key))
        {
            Reset();
            return false;
        }
        return found;
    }

    private bool MergedMoveNext(Id0Overlay overlay)
    {
        if (!IsValid)
            return false;
        if (merge is not { Active: true, Forward: true } || merge.Version != overlay.Version)
            return Reposition(overlay, SeekMode.Greater);
        if (onOverlay)
        {
            if (depth >= 0 && StoredKey.SequenceEqual(merge.Key))
                StoredMoveNext();
            merge.Position = overlay.GetNext(merge.Position);
        }
        else
        {
            StoredMoveNext();
        }
        return SettleForward(overlay);
    }

    private bool MergedMovePrev(Id0Overlay overlay)
    {
        if (!IsValid)
            return false;
        if (merge is not { Active: true, Forward: false } || merge.Version != overlay.Version)
            return Reposition(overlay, SeekMode.Less);
        if (onOverlay)
        {
            if (depth >= 0 && StoredKey.SequenceEqual(merge.Key))
                StoredMovePrev();
            merge.Position = overlay.GetPrevious(merge.Position);
        }
        else
        {
            StoredMovePrev();
        }
        return SettleBackward(overlay);
    }

    // Seeks again from the current key after a change of direction or an overlay change.
    private bool Reposition(Id0Overlay overlay, SeekMode mode)
    {
        Span<byte> key = stackalloc byte[BTree.MaxKeyLength];
        var current = Key;
        current.CopyTo(key);
        return MergedSeek(overlay, key[..current.Length], mode);
    }

    // Picks the smaller of the stored and overlay candidates, skipping deleted keys.
    private bool SettleForward(Id0Overlay overlay)
    {
        while (merge!.Position.IsValid)
        {
            var entry = overlay.GetEntry(merge.Position);
            int cmp = depth >= 0 ? StoredKey.SequenceCompareTo(entry.Key) : 1;
            if (cmp < 0)
                break;
            if (entry.Value is not null)
                return SetOverlayEntry(entry);
            if (cmp == 0)
                StoredMoveNext();
            merge.Position = overlay.GetNext(merge.Position);
        }
        return SetStoredEntry();
    }

    private bool SettleBackward(Id0Overlay overlay)
    {
        while (merge!.Position.IsValid)
        {
            var entry = overlay.GetEntry(merge.Position);
            int cmp = depth >= 0 ? StoredKey.SequenceCompareTo(entry.Key) : -1;
            if (cmp > 0)
                break;
            if (entry.Value is not null)
                return SetOverlayEntry(entry);
            if (cmp == 0)
                StoredMovePrev();
            merge.Position = overlay.GetPrevious(merge.Position);
        }
        return SetStoredEntry();
    }

    private bool SetOverlayEntry(Id0Overlay.Entry entry)
    {
        onOverlay = true;
        merge!.Key = entry.Key;
        merge.Value = entry.Value;
        return true;
    }

    private bool SetStoredEntry()
    {
        onOverlay = false;
        merge!.Key = null;
        merge.Value = null;
        return depth >= 0;
    }

    private void ResetStored()
    {
        depth = -1;
        atLeaf = false;
    }

    private bool StoredMoveFirst()
    {
        ResetStored();
        return tree.RootPage != 0 && DescendLeftmost(tree.RootPage, 0);
    }

    private bool StoredMoveLast()
    {
        ResetStored();
        return tree.RootPage != 0 && DescendRightmost(tree.RootPage, 0);
    }

    private bool StoredSeek(ReadOnlySpan<byte> key, SeekMode mode)
    {
        bool found = SeekLowerBound(key, out bool exact);
        switch (mode)
        {
            case SeekMode.Equal:
                if (found && exact)
                    return true;
                ResetStored();
                return false;
            case SeekMode.GreaterOrEqual:
                return found;
            case SeekMode.Greater:
                return found && (!exact || StoredMoveNext());
            case SeekMode.LessOrEqual:
                return found ? exact || StoredMovePrev() : StoredMoveLast();
            case SeekMode.Less:
                return found ? StoredMovePrev() : StoredMoveLast();
            default:
                throw new ArgumentOutOfRangeException(nameof(mode));
        }
    }

    private bool StoredMoveNext()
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

    private bool StoredMovePrev()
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
        ResetStored();
        exact = false;
        uint pageNumber = tree.RootPage;
        if (pageNumber == 0)
            return false;

        for (int d = 0; d < BTree.MaxDepth; d++)
        {
            var page = tree.EnterPage(pageNumber);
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
            int found = BTree.FindInLeaf(page, 0, key, 0, out int indent, out exact);
            return found < page.Count ? SetFoundLeafEntry(page, found, key, indent) : AscendForward();
        }
        Page.ThrowCorrupt(pageNumber, "tree deeper than the depth limit");
        return false;
    }

    // Positions on leaf entry `entry`, whose key starts with key[..indent].
    private bool SetFoundLeafEntry(in Page page, int entry, ReadOnlySpan<byte> key, int indent)
    {
        positions[depth] = entry;
        key[..indent].CopyTo(keyBuffer);
        SetLeafEntry(page, entry, indent);
        return true;
    }

    /// <summary>
    /// Seeks to the first key &gt;= <paramref name="key"/>, scanning on from the current leaf entry when the
    /// key is ahead of it on the same page. Cheaper than <see cref="Seek"/> for ascending targets.
    /// </summary>
    internal bool SeekForward(ReadOnlySpan<byte> key)
    {
        if (tree.Overlay is null && depth >= 0 && atLeaf)
        {
            var current = keyBuffer.AsSpan(0, keyLength);
            int match = current.CommonPrefixLength(key);
            if (match < key.Length && (match == keyLength || current[match] < key[match]))
            {
                var page = tree.GetPage(pages[depth]);
                int found = BTree.FindInLeaf(page, positions[depth] + 1, key, match, out int indent, out _);
                if (found < page.Count)
                    return SetFoundLeafEntry(page, found, key, indent);
            }
        }
        return Seek(key);
    }

    private bool DescendLeftmost(uint pageNumber, int d)
    {
        for (; d < BTree.MaxDepth; d++)
        {
            var page = tree.EnterPage(pageNumber);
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
            var page = tree.EnterPage(pageNumber);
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
        ResetStored();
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
        ResetStored();
        return false;
    }

    private bool EmptyLeaf(in Page page)
    {
        if (depth != 0)
            Page.ThrowCorrupt(page.Number, "empty leaf below the root");
        ResetStored();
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

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ThrowIfInvalid()
    {
        if (depth < 0)
            ThrowNotOnRecord();
    }

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    private static void ThrowNotOnRecord() => throw new InvalidOperationException("cursor is not on a record");

    // The overlay entry at Position is the next candidate in the direction of travel. When the
    // overlay and the stored tree hold the same key, the overlay entry wins.
    private sealed class MergeState
    {
        public bool Active;
        public bool Forward;
        public int Version;
        public OverlayPosition Position;
        public byte[]? Key;
        public byte[]? Value;

        public void Clear()
        {
            Active = false;
            Key = null;
            Value = null;
        }
    }
}
