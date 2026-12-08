using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace IdbParser.Id0;

public enum BTreeVersion : byte
{
    V15,
    V16,
    V20,
}

/// <summary>Field layout of B-tree pages for one version (spec: ID0 B-tree, Page).</summary>
internal sealed class PageFormat
{
    public static readonly PageFormat V15 = new(countOffset: 2, widePageNumbers: false, indexEntrySize: 4, leafEntrySize: 4, wideIndent: false, entryOffsetPosition: 2, recordPrefix: 1, hasFreeDirectory: false);
    public static readonly PageFormat V16 = new(countOffset: 4, widePageNumbers: true, indexEntrySize: 6, leafEntrySize: 6, wideIndent: false, entryOffsetPosition: 4, recordPrefix: 1, hasFreeDirectory: true);
    public static readonly PageFormat V20 = new(countOffset: 4, widePageNumbers: true, indexEntrySize: 6, leafEntrySize: 6, wideIndent: true, entryOffsetPosition: 4, recordPrefix: 0, hasFreeDirectory: true);

    private PageFormat(int countOffset, bool widePageNumbers, int indexEntrySize, int leafEntrySize, bool wideIndent, int entryOffsetPosition, int recordPrefix, bool hasFreeDirectory)
    {
        HasFreeDirectory = hasFreeDirectory;
        CountOffset = countOffset;
        EntriesOffset = countOffset + 2;
        WidePageNumbers = widePageNumbers;
        IndexEntrySize = indexEntrySize;
        LeafEntrySize = leafEntrySize;
        WideIndent = wideIndent;
        EntryOffsetPosition = entryOffsetPosition;
        RecordPrefix = recordPrefix;
    }

    public int CountOffset { get; }
    public int EntriesOffset { get; }

    /// <summary>Page numbers are u32 (u16 in 1.5).</summary>
    public bool WidePageNumbers { get; }

    public int IndexEntrySize { get; }
    public int LeafEntrySize { get; }

    /// <summary>Leaf indent is u16 (u8 in 1.5 and 1.6).</summary>
    public bool WideIndent { get; }

    /// <summary>Position of the u16 record offset inside an entry.</summary>
    public int EntryOffsetPosition { get; }

    /// <summary>Bytes before the key length of each record (a zero byte in 1.5 and 1.6).</summary>
    public int RecordPrefix { get; }

    /// <summary>The free-page directory layout is known (no 1.5 sample).</summary>
    public bool HasFreeDirectory { get; }

    public static PageFormat Get(BTreeVersion version) => version switch
    {
        BTreeVersion.V15 => V15,
        BTreeVersion.V16 => V16,
        _ => V20,
    };
}

/// <summary>View of one B-tree page.</summary>
internal readonly ref struct Page
{
    private readonly ReadOnlySpan<byte> data;
    private readonly PageFormat format;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Page(ReadOnlySpan<byte> data, PageFormat format, uint number)
    {
        this.data = data;
        this.format = format;
        Number = number;
        Preceding = format.WidePageNumbers ? BinaryPrimitives.ReadUInt32LittleEndian(data) : BinaryPrimitives.ReadUInt16LittleEndian(data);
        Count = BinaryPrimitives.ReadUInt16LittleEndian(data[format.CountOffset..]);
        int entrySize = Preceding == 0 ? format.LeafEntrySize : format.IndexEntrySize;
        if (format.EntriesOffset + Count * entrySize > data.Length)
            ThrowCorrupt(number, "entry count exceeds page");
    }

    public uint Number { get; }
    public ReadOnlySpan<byte> Data => data;

    /// <summary>Page holding keys before the first entry; 0 on leaf pages.</summary>
    public uint Preceding { get; }

    public int Count { get; }
    public bool IsLeaf => Preceding == 0;

    /// <summary>Child page of slot <paramref name="slot"/>: 0 is the preceding page, n is the child of entry n - 1.</summary>
    public uint GetChildOfSlot(int slot)
    {
        if (slot == 0)
            return Preceding;
        int p = format.EntriesOffset + (slot - 1) * format.IndexEntrySize;
        return format.WidePageNumbers ? BinaryPrimitives.ReadUInt32LittleEndian(data[p..]) : BinaryPrimitives.ReadUInt16LittleEndian(data[p..]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int GetIndent(int entry)
    {
        int p = format.EntriesOffset + entry * format.LeafEntrySize;
        return format.WideIndent ? BinaryPrimitives.ReadUInt16LittleEndian(data[p..]) : data[p];
    }

    /// <summary>First leaf entry from <paramref name="entry"/> whose indent is at most <paramref name="limit"/>, or <see cref="Count"/>.</summary>
    public int SkipLongerIndents(int entry, int limit)
    {
        // The constructor checked that Count entries fit in the page.
        ref byte entries = ref Unsafe.Add(ref MemoryMarshal.GetReference(data), format.EntriesOffset);
        int size = format.LeafEntrySize;
        int count = Count;
        if (format.WideIndent)
        {
            for (; entry < count; entry++)
            {
                ushort indent = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref entries, entry * size));
                if (!BitConverter.IsLittleEndian)
                    indent = BinaryPrimitives.ReverseEndianness(indent);
                if (indent <= limit)
                    break;
            }
        }
        else
        {
            for (; entry < count && Unsafe.Add(ref entries, entry * size) > limit; entry++)
            {
            }
        }
        return entry;
    }

    /// <summary>Key bytes stored for <paramref name="entry"/>: the full key on index pages, the suffix after the indent on leaf pages.</summary>
    public ReadOnlySpan<byte> GetStoredKey(int entry)
    {
        GetRecord(entry, out int keyStart, out int keyLength, out _, out _);
        return data.Slice(keyStart, keyLength);
    }

    public ReadOnlySpan<byte> GetValue(int entry)
    {
        GetRecord(entry, out _, out _, out int valueStart, out int valueLength);
        return data.Slice(valueStart, valueLength);
    }

    /// <summary>Offset of the tail entry that follows the last entry.</summary>
    public int TailOffset => format.EntriesOffset + Count * (IsLeaf ? format.LeafEntrySize : format.IndexEntrySize);

    /// <summary>First field of the tail entry, meaning unknown: u32, u16 in 1.5.</summary>
    public uint TailWord
    {
        get
        {
            var tail = GetTail();
            return format.WidePageNumbers ? BinaryPrimitives.ReadUInt32LittleEndian(tail) : BinaryPrimitives.ReadUInt16LittleEndian(tail);
        }
    }

    /// <summary>Free-space offset of the tail entry; equals the lowest record offset in all samples.</summary>
    public int FreeOffset => BinaryPrimitives.ReadUInt16LittleEndian(GetTail()[format.EntryOffsetPosition..]);

    /// <summary>Page offset of the record of <paramref name="entry"/>, before the 1.x prefix byte.</summary>
    public int GetRecordOffset(int entry)
    {
        int entrySize = IsLeaf ? format.LeafEntrySize : format.IndexEntrySize;
        return BinaryPrimitives.ReadUInt16LittleEndian(data[(format.EntriesOffset + entry * entrySize + format.EntryOffsetPosition)..]);
    }

    /// <summary>Bytes of the record of <paramref name="entry"/>: prefix, key and value with their lengths.</summary>
    public int GetRecordLength(int entry)
    {
        GetRecord(entry, out _, out _, out int valueStart, out int valueLength);
        return valueStart + valueLength - GetRecordOffset(entry);
    }

    /// <summary>
    /// Leaf run field (spec: ID0 B-tree, Page): u16 in 2.0, u8 in 1.6; in 1.5 the u8 after the
    /// indent, meaning unknown.
    /// </summary>
    public int GetRun(int entry)
    {
        int p = format.EntriesOffset + entry * format.LeafEntrySize;
        return format.WideIndent ? BinaryPrimitives.ReadUInt16LittleEndian(data[(p + 2)..]) : data[p + 1];
    }

    /// <summary>The u16 after the run byte of a 1.6 leaf entry (0 in all samples); 0 for other versions.</summary>
    public int GetLeafPadding(int entry)
    {
        if (format.WideIndent || !format.WidePageNumbers)
            return 0;
        return BinaryPrimitives.ReadUInt16LittleEndian(data[(format.EntriesOffset + entry * format.LeafEntrySize + 2)..]);
    }

    private ReadOnlySpan<byte> GetTail()
    {
        int tail = TailOffset;
        if (tail + format.EntryOffsetPosition + 2 > data.Length)
            ThrowCorrupt(Number, "tail entry outside page");
        return data[tail..];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void GetRecord(int entry, out int keyStart, out int keyLength, out int valueStart, out int valueLength)
    {
        int entrySize = IsLeaf ? format.LeafEntrySize : format.IndexEntrySize;
        int p = BinaryPrimitives.ReadUInt16LittleEndian(data[(format.EntriesOffset + entry * entrySize + format.EntryOffsetPosition)..]) + format.RecordPrefix;
        if (p + 2 > data.Length)
            ThrowCorrupt(Number, "record offset outside page");
        keyLength = BinaryPrimitives.ReadUInt16LittleEndian(data[p..]);
        keyStart = p + 2;
        p = keyStart + keyLength;
        if (p + 2 > data.Length)
            ThrowCorrupt(Number, "key outside page");
        valueLength = BinaryPrimitives.ReadUInt16LittleEndian(data[p..]);
        valueStart = p + 2;
        if (valueStart + valueLength > data.Length)
            ThrowCorrupt(Number, "value outside page");
    }

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    public static void ThrowCorrupt(uint page, string what) =>
        throw new InvalidDataException($"ID0 page {page}: {what}");
}
