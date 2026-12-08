using System.Buffers.Binary;

namespace IdbParser.Id0;

/// <summary>
/// Builds one B-tree index or leaf page in a caller buffer (spec: ID0 B-tree, Page). Entries are
/// added in key order; a record goes at a given offset or, by default, right below the lowest
/// record so far, which packs records from the page end in entry order.
/// </summary>
public ref struct PageWriter
{
    private readonly Span<byte> page;
    private readonly PageFormat format;
    private readonly bool isLeaf;
    private int count;
    private int lowestRecord;

    /// <summary>Clears <paramref name="page"/> and starts a page; <paramref name="preceding"/> 0 makes a leaf.</summary>
    public PageWriter(Span<byte> page, BTreeVersion version, uint preceding)
    {
        this.page = page;
        format = PageFormat.Get(version);
        isLeaf = preceding == 0;
        lowestRecord = page.Length;
        page.Clear();
        if (format.WidePageNumbers)
            BinaryPrimitives.WriteUInt32LittleEndian(page, preceding);
        else
            BinaryPrimitives.WriteUInt16LittleEndian(page, checked((ushort)preceding));
    }

    public readonly int Count => count;

    private readonly int EntrySize => isLeaf ? format.LeafEntrySize : format.IndexEntrySize;

    /// <summary>Tail entry size: a page number field and the u16 free offset.</summary>
    private readonly int TailSize => format.EntryOffsetPosition + 2;

    public readonly int GetRecordLength(int keyLength, int valueLength) => format.RecordPrefix + 2 + keyLength + 2 + valueLength;

    /// <summary>Bytes left for one more entry slot and its record.</summary>
    public readonly int FreeSpace => lowestRecord - (format.EntriesOffset + (count + 1) * EntrySize + TailSize);

    /// <summary>Adds an entry with its record right below the lowest record; false when it does not fit.</summary>
    public bool TryAdd(uint child, int indent, int run, ReadOnlySpan<byte> key, ReadOnlySpan<byte> value)
    {
        int length = GetRecordLength(key.Length, value.Length);
        if (length > FreeSpace)
            return false;
        Add(child, indent, run, key, value, lowestRecord - length);
        return true;
    }

    /// <summary>
    /// Adds an entry whose record starts at <paramref name="recordOffset"/>. <paramref name="child"/>
    /// is used on index pages, <paramref name="indent"/> and <paramref name="run"/> on leaf pages.
    /// <paramref name="key"/> is the full key on index pages and the suffix after the indent on leaves.
    /// </summary>
    public void Add(uint child, int indent, int run, ReadOnlySpan<byte> key, ReadOnlySpan<byte> value, int recordOffset)
    {
        int slot = format.EntriesOffset + count * EntrySize;
        var e = page.Slice(slot, EntrySize);
        if (isLeaf)
        {
            if (format.WideIndent)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(e, checked((ushort)indent));
                BinaryPrimitives.WriteUInt16LittleEndian(e[2..], checked((ushort)run));
            }
            else
            {
                e[0] = checked((byte)indent);
                e[1] = checked((byte)run);
            }
        }
        else if (format.WidePageNumbers)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(e, child);
        }
        else
        {
            BinaryPrimitives.WriteUInt16LittleEndian(e, checked((ushort)child));
        }
        BinaryPrimitives.WriteUInt16LittleEndian(e[format.EntryOffsetPosition..], checked((ushort)recordOffset));

        var r = page.Slice(recordOffset, GetRecordLength(key.Length, value.Length));
        int p = format.RecordPrefix;
        BinaryPrimitives.WriteUInt16LittleEndian(r[p..], checked((ushort)key.Length));
        key.CopyTo(r[(p + 2)..]);
        p += 2 + key.Length;
        BinaryPrimitives.WriteUInt16LittleEndian(r[p..], checked((ushort)value.Length));
        value.CopyTo(r[(p + 2)..]);
        count++;
        lowestRecord = Math.Min(lowestRecord, recordOffset);
    }

    /// <summary>
    /// Sets each leaf run field to the number of directly following entries with the same indent,
    /// not counting the page's last entry (spec: Leaf run field).
    /// </summary>
    public readonly void ComputeRuns()
    {
        if (!isLeaf)
            return;
        int run = 0;
        for (int i = count - 1; i >= 0; i--)
        {
            if (i + 1 < count - 1 && GetIndent(i + 1) == GetIndent(i))
                run++;
            else
                run = 0;
            int p = format.EntriesOffset + i * format.LeafEntrySize;
            if (format.WideIndent)
                BinaryPrimitives.WriteUInt16LittleEndian(page[(p + 2)..], checked((ushort)run));
            else
                page[p + 1] = checked((byte)run);
        }
    }

    /// <summary>
    /// Writes the entry count and tail entry. <paramref name="gap"/> fills the bytes between the
    /// tail entry and the lowest record (stale data in IDA pages); empty leaves them zero.
    /// </summary>
    public readonly void Finish(uint tailWord, ReadOnlySpan<byte> gap)
    {
        BinaryPrimitives.WriteUInt16LittleEndian(page[format.CountOffset..], checked((ushort)count));
        int tail = format.EntriesOffset + count * EntrySize;
        if (format.WidePageNumbers)
            BinaryPrimitives.WriteUInt32LittleEndian(page[tail..], tailWord);
        else
            BinaryPrimitives.WriteUInt16LittleEndian(page[tail..], checked((ushort)tailWord));
        BinaryPrimitives.WriteUInt16LittleEndian(page[(tail + format.EntryOffsetPosition)..], checked((ushort)lowestRecord));
        if (gap.IsEmpty)
            return;
        int gapStart = tail + TailSize;
        if (gap.Length != lowestRecord - gapStart)
            throw new ArgumentException($"gap is {gap.Length} bytes, the page has {lowestRecord - gapStart}", nameof(gap));
        gap.CopyTo(page[gapStart..]);
    }

    private readonly int GetIndent(int entry)
    {
        int p = format.EntriesOffset + entry * format.LeafEntrySize;
        return format.WideIndent ? BinaryPrimitives.ReadUInt16LittleEndian(page[p..]) : page[p];
    }
}
