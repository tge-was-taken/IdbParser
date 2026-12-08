using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace IdbParser.Database;

/// <summary>Address range of ID1 flags; <see cref="Offset"/> is the section offset of the first flag word.</summary>
public readonly record struct FlagRange(ulong Start, ulong End, long Offset);

/// <summary>
/// ID1 header fields as stored (spec: ID1). <see cref="Version"/> and <see cref="Unknown0C"/> exist in
/// the VA* form only. <see cref="Length"/> is the end of the range table.
/// </summary>
public readonly record struct Id1Header(uint Magic, uint Version, uint RangeCount, uint Unknown0C, uint PageCount, int Length)
{
    public bool IsVaStar => Magic == FlagTable.VaStarMagic;
}

/// <summary>Address range [Start, End).</summary>
public readonly record struct AddressRange(ulong Start, ulong End);

/// <summary>
/// One item stored in the ID2 section: <see cref="Start"/> to <see cref="End"/> is the item,
/// <see cref="Next"/> the following item or address. A tail entry has no byte value of its own.
/// </summary>
public readonly record struct SparseEntry(ulong Start, ulong End, ulong Next, uint Flags, bool IsTail);

/// <summary>
/// ID2 layout apart from the entries: the two range lists and the number of bytes the decoder
/// consumed, terminator included.
/// </summary>
public sealed record Id2Layout(AddressRange[] FirstRanges, AddressRange[] SecondRanges, long DecodedLength);

/// <summary>One ID2 entry: flags for <see cref="Length"/> addresses from <see cref="Start"/>.</summary>
public readonly record struct SparseFlags(ulong Start, uint Flags, ulong Length);

/// <summary>
/// Flag words per address (spec: ID1, ID2). ID1 holds dense ranges of u32 flags; ID2 holds
/// sparse entries for addresses outside them.
/// </summary>
public sealed class FlagTable
{
    private const int PageSize = 0x2000;
    internal const uint VaStarMagic = 0x002A4156;

    private static ReadOnlySpan<byte> Id2Magic => [(byte)'I', (byte)'D', (byte)'A', (byte)'S', 0x1D, 0xA5, 0x55, 0x55, 0x00];

    private readonly Section? id1;
    private readonly Section? id2;
    private readonly int wordSize;
    // Ranges as read (offsets into the stored section) and as they are now; they differ after
    // AddId1Range, which also lays the current ranges out again.
    private readonly FlagRange[] storedRanges;
    private FlagRange[] ranges;
    private bool rangesChanged;
    private readonly Id1Header id1Header;
    private SparseFlags[]? sparse;
    private Id2Layout? id2Layout;
    private SortedDictionary<ulong, uint>? id1Edits;
    private readonly List<SparseFlags>? added = null;
    private MergedRange? merged;

    internal FlagTable(Section? id1, Section? id2, int wordSize)
    {
        this.id1 = id1;
        this.id2 = id2;
        this.wordSize = wordSize;
        storedRanges = id1 is null ? [] : ReadRanges(id1, wordSize, out id1Header);
        ranges = storedRanges;
    }

    /// <summary>ID1 header as stored; default when there is no ID1 section.</summary>
    public Id1Header Id1Header => id1Header;

    /// <summary>
    /// Section offset after the last flag word of any range. Bytes from here to the section end are
    /// zero in VA* sections; Va* sections fill the last page with flag words past the range end.
    /// </summary>
    public long Id1DataEnd
    {
        get
        {
            long end = 0;
            foreach (var range in ranges)
                end = Math.Max(end, range.Offset + (long)(range.End - range.Start) * 4);
            return end;
        }
    }

    /// <summary>ID1 bytes after the last flag word (after the header page at least): zero in VA*, flag words past the last range in Va*.</summary>
    public ReadOnlySpan<byte> Id1Tail
    {
        get
        {
            if (id1 is null)
                return default;
            long end = Math.Min(Math.Max(Id1DataEnd, PageSize), id1.Length);
            return id1.GetSpan(end, checked((int)(id1.Length - end)));
        }
    }

    /// <summary>ID2 range lists and decoded length; null without an ID2 section. Parsed on first use.</summary>
    public Id2Layout? Id2Layout
    {
        get
        {
            if (sparse is null)
                sparse = ReadSparse(id2, wordSize, out id2Layout);
            return id2Layout;
        }
    }

    /// <summary>ID1 ranges, sorted by start address.</summary>
    public ReadOnlySpan<FlagRange> Ranges => ranges;

    /// <summary>ID2 entries, sorted by address. Parsed on first use.</summary>
    public ReadOnlySpan<SparseFlags> SparseEntries => sparse ??= ReadSparse(id2, wordSize, out id2Layout);

    /// <summary>ID1 flag words were changed since open.</summary>
    internal bool HasId1Edits => id1Edits is not null || rangesChanged;

    /// <summary>ID2 entries were changed since open.</summary>
    internal bool HasId2Edits { get; private set; }

    /// <summary>
    /// Flag words of one ID1 range, one per address. After edits inside the range this is a copy
    /// with the edits applied, kept until the next edit.
    /// </summary>
    public ReadOnlySpan<uint> GetFlags(in FlagRange range)
    {
        long count = (long)(range.End - range.Start);
        if (count > int.MaxValue / 4)
            throw new InvalidOperationException("range too large for one span");
        var copy = merged;
        if (copy is not null && copy.Range == range)
            return copy.Words;
        uint[]? words = null;
        ReadOnlySpan<uint> stored;
        ulong rangeStart = range.Start, rangeEnd = range.End;
        int index = Array.FindIndex(storedRanges, r => r.Start == rangeStart && r.End == rangeEnd);
        if (index >= 0)
        {
            stored = MemoryMarshal.Cast<byte, uint>(id1!.GetSpan(storedRanges[index].Offset, (int)count * 4));
        }
        else
        {
            words = new uint[count];
            foreach (var r in storedRanges)
            {
                ulong start = Math.Max(r.Start, range.Start), end = Math.Min(r.End, range.End);
                if (start >= end)
                    continue;
                var part = MemoryMarshal.Cast<byte, uint>(id1!.GetSpan(r.Offset + (long)(start - r.Start) * 4, (int)(end - start) * 4));
                part.CopyTo(words.AsSpan((int)(start - range.Start)));
            }
            stored = words;
        }
        if (id1Edits is null && words is null)
            return stored;
        if (id1Edits is not null)
        {
            foreach (var (ea, flags) in id1Edits)
            {
                if (ea < range.Start || ea >= range.End)
                    continue;
                words ??= stored.ToArray();
                words[ea - range.Start] = flags;
            }
        }
        if (words is null)
            return stored;
        merged = new MergedRange(range, words);
        return words;
    }

    /// <summary>Whether <paramref name="ea"/> has its own flag word: in an ID1 range or an ID2 entry.</summary>
    internal bool HasStoredFlags(ulong ea)
    {
        if (FindRange(ea) >= 0)
            return true;
        var entries = SparseEntries;
        int i = FindLastSparse(entries, ea);
        return i >= 0 && entries[i].Start == ea;
    }

    /// <summary>
    /// Clears then sets bits of the flag word at <paramref name="ea"/> (ID1 or an ID2 entry at that
    /// address). Throws when the address has no stored flag word.
    /// </summary>
    internal void UpdateFlags(ulong ea, uint clear, uint set)
    {
        int index = FindRange(ea);
        if (index >= 0)
        {
            uint old = GetFlags(ea);
            uint value = (old & ~clear) | set;
            if (value == old)
                return;
            id1Edits ??= [];
            id1Edits[ea] = value;
            merged = null;
            return;
        }
        var entries = SparseEntries;
        int i = FindLastSparse(entries, ea);
        if (i < 0 || entries[i].Start != ea)
            throw new InvalidOperationException($"no flags stored at 0x{ea:X}");
        var entry = entries[i];
        uint updated = (entry.Flags & ~clear) | set;
        if (updated == entry.Flags)
            return;
        sparse![i] = entry with { Flags = updated };
        HasId2Edits = true;
    }

    /// <summary>Whether <paramref name="ea"/> is inside an ID1 range.</summary>
    internal bool IsInId1(ulong ea) => FindRange(ea) >= 0;

    /// <summary>Replaces the ID1 flag word at <paramref name="ea"/>; the address must be in an ID1 range.</summary>
    internal void SetId1Flags(ulong ea, uint value)
    {
        if (FindRange(ea) < 0)
            throw new InvalidOperationException($"0x{ea:X} is outside the ID1 ranges");
        if (GetFlags(ea) == value)
            return;
        id1Edits ??= [];
        id1Edits[ea] = value;
        merged = null;
    }

    /// <summary>
    /// Makes [<paramref name="start"/>, <paramref name="end"/>) part of ID1 with zero flag words, as
    /// IDA does for a new or grown segment: a range that ends at start or begins at end grows,
    /// otherwise a new range is added. Ranges are then laid out in address order from 0x2000.
    /// </summary>
    internal void AddId1Range(ulong start, ulong end)
    {
        if (id1 is null || !id1Header.IsVaStar)
            throw new NotSupportedException("ID1 ranges are only added in the VA* form");
        if (start >= end)
            throw new ArgumentOutOfRangeException(nameof(end));
        if (OverlapsId1(start, end) || OverlapsId2(start, end))
            throw new InvalidOperationException($"0x{start:X}-0x{end:X} already has flags");
        var list = new List<FlagRange>(ranges);
        int before = list.FindIndex(r => r.End == start);
        int after = list.FindIndex(r => r.Start == end);
        if (before >= 0 && after >= 0)
            throw new NotSupportedException($"0x{start:X}-0x{end:X} joins two ID1 ranges; IDA's result was not observed");
        if (before >= 0)
            list[before] = list[before] with { End = end };
        else if (after >= 0)
            list[after] = list[after] with { Start = start };
        else
            list.Add(new FlagRange(start, end, 0));
        list.Sort(static (a, b) => a.Start.CompareTo(b.Start));
        long offset = PageSize;
        for (int i = 0; i < list.Count; i++)
        {
            list[i] = list[i] with { Offset = offset };
            offset += (long)(list[i].End - list[i].Start) * 4;
        }
        ranges = [.. list];
        rangesChanged = true;
        merged = null;
    }

    /// <summary>Whether any address in [start, end) is in an ID1 range.</summary>
    internal bool OverlapsId1(ulong start, ulong end)
    {
        foreach (var r in ranges)
        {
            if (r.Start < end && start < r.End)
                return true;
        }
        return false;
    }

    /// <summary>Whether ID2 has an entry or a listed range in [start, end).</summary>
    internal bool OverlapsId2(ulong start, ulong end)
    {
        var entries = SparseEntries;
        int i = FindLastSparse(entries, end - 1);
        if (i >= 0 && entries[i].Start >= start)
            return true;
        if (i >= 0 && entries[i].Length > 0 && entries[i].Start + entries[i].Length > start)
            return true;
        if (Id2Layout is { } layout)
        {
            foreach (var r in layout.FirstRanges.Concat(layout.SecondRanges))
            {
                if (r.Start < end && start < r.End)
                    return true;
            }
        }
        return false;
    }

    /// <summary>ID2 entries added by edits, in address order; written after the entries the database kept.</summary>
    internal IReadOnlyList<SparseFlags> AddedSparseEntries => added ?? (IReadOnlyList<SparseFlags>)[];

    /// <summary>
    /// ID2 items in order (spec: ID2). Tail entries are not items: they only say that the address
    /// has its own flag word, so it is not covered by the item before it. The last item reaches the
    /// end of the section.
    /// </summary>
    public IReadOnlyList<SparseEntry> EnumerateItems()
    {
        var entries = SparseEntries;
        var items = new List<SparseEntry>();
        for (int i = 0; i < entries.Length; i++)
        {
            var e = entries[i];
            if (e.Length == 0)
            {
                if (ByteFlags.IsTail(e.Flags))
                    continue;
                uint flags = e.Flags;
                ulong next = i + 1 < entries.Length ? entries[i + 1].Start : SparseEnd();
                items.Add(new SparseEntry(e.Start, e.Start + ByteSize(flags), next, flags, false));
                continue;
            }
            var flags2 = e.Flags;
            // Head entries with the tail class are items without a byte layout IDA could give a
            // length; they run up to the entry after them.
            ulong end = ByteFlags.IsTail(flags2)
                ? (i + 1 < entries.Length ? entries[i + 1].Start : e.Start + e.Length)
                : e.Start + e.Length;
            items.Add(new SparseEntry(e.Start, end, i + 1 < entries.Length ? entries[i + 1].Start : SparseEnd(), flags2, false));
        }
        return items;
    }

    /// <summary>Length in bytes of the value of one data item type; 1 when the type has no fixed size.</summary>
    public static ulong ByteSize(uint flags) => ((flags & ByteFlags.DataTypeMask) >> 28) switch
    {
        1 => 2,
        2 => 4,
        3 => 8,
        4 => 10,
        7 => 16,
        8 => 4,
        9 => 8,
        0xA => 16,
        0xE => 32,
        0xF => 64,
        _ => 1,
    };

    /// <summary>Address after the last stored item: the last range end, or the end of the last ID2 entry.</summary>
    internal ulong SparseEnd()
    {
        ulong end = ranges.Length > 0 ? ranges[^1].End : 0;
        foreach (var entry in SparseEntries)
        {
            ulong item = entry.Start + (entry.Length == 0 ? 1 : entry.Length);
            end = Math.Max(end, item);
        }
        return end;
    }

    /// <summary>ID2 entries and the length of each entry as stored, for a writer that keeps the section byte for byte.</summary>
    internal (SparseFlags Entry, int RawLength)[] SparseRawEntries()
    {
        var entries = SparseEntries;
        var raw = new (SparseFlags, int)[entries.Length];
        ulong address = 0;
        var data = id2!.AsSpan();
        int at = 9 + RangeListLength(data, 9, wordSize, out _);
        at += RangeListLength(data, at, wordSize, out _);
        for (int i = 0; i < entries.Length; i++)
        {
            var r = new PackedReader(data[at..]);
            address += r.ReadEa(wordSize);
            uint flags = r.ReadDd();
            ulong length = r.ReadEa(wordSize);
            raw[i] = (new SparseFlags(address, flags, length), (int)r.Position);
            at += (int)r.Position;
        }
        return raw;
    }

    private static int RangeListLength(ReadOnlySpan<byte> data, int at, int word, out int length)
    {
        // The two range lists are encoded, so the entry area starts at the decoded length.
        ulong address = 0;
        var r = new PackedReader(data[at..]);
        length = (int)r.ReadDd();
        for (uint i = 0; i < length; i++)
        {
            address += r.ReadEa(word);
            address += r.ReadEa(word);
        }
        return r.Position;
    }

    private sealed record MergedRange(FlagRange Range, uint[] Words);

    /// <summary>
    /// Flags of one address: ID1 first, then the ID2 entry at the address. An address inside an
    /// ID2 item without its own entry is a tail without a value.
    /// </summary>
    public bool TryGetFlags(ulong ea, out uint flags)
    {
        int index = FindRange(ea);
        if (index >= 0)
        {
            if (id1Edits is not null && id1Edits.TryGetValue(ea, out flags))
                return true;
            int stored = rangesChanged ? FindRange(storedRanges, ea) : index;
            if (stored < 0)
            {
                flags = 0;
                return true;
            }
            var range = storedRanges[stored];
            flags = BinaryPrimitives.ReadUInt32LittleEndian(id1!.GetSpan(range.Offset + (long)(ea - range.Start) * 4, 4));
            return true;
        }
        var entries = SparseEntries;
        int i = FindLastSparse(entries, ea);
        if (i >= 0 && entries[i].Start == ea)
        {
            flags = entries[i].Flags;
            return true;
        }
        // Tail entries have length 0; the item length is on the head entry.
        for (; i >= 0; i--)
        {
            var e = entries[i];
            if (e.Length == 0 && ByteFlags.IsTail(e.Flags))
                continue;
            if (ea - e.Start < e.Length)
            {
                flags = ByteFlags.ClassTail;
                return true;
            }
            break;
        }
        flags = 0;
        return false;
    }

    private static int FindLastSparse(ReadOnlySpan<SparseFlags> entries, ulong ea)
    {
        int lo = 0, hi = entries.Length - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) >>> 1;
            if (entries[mid].Start <= ea)
                lo = mid + 1;
            else
                hi = mid - 1;
        }
        return hi;
    }

    public uint GetFlags(ulong ea) => TryGetFlags(ea, out uint flags) ? flags : 0;

    private int FindRange(ulong ea) => FindRange(ranges, ea);

    private static int FindRange(FlagRange[] ranges, ulong ea)
    {
        int lo = 0, hi = ranges.Length - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) >>> 1;
            var r = ranges[mid];
            if (ea < r.Start)
                hi = mid - 1;
            else if (ea >= r.End)
                lo = mid + 1;
            else
                return mid;
        }
        return -1;
    }

    // "VA*\0": u32 3, u32 range count, u32 0x800, u32 page count, then (word start, word end)
    // pairs; flags start at 0x2000, range after range. "Va0".."Va4": u16 range count, u16 page
    // count, then (word start, word end, word offset of the flags).
    private static FlagRange[] ReadRanges(Section section, int word, out Id1Header header)
    {
        header = default;
        if (section.Length < 16)
            return [];
        var head = section.GetSpan(0, (int)Math.Min(section.Length, PageSize));
        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(head);
        FlagRange[] result;
        if (magic == VaStarMagic)
        {
            uint stored = BinaryPrimitives.ReadUInt32LittleEndian(head[8..]);
            int count = (int)stored;
            CheckCount(count, 0x14, 2 * word, head.Length);
            header = new Id1Header(
                magic,
                BinaryPrimitives.ReadUInt32LittleEndian(head[4..]),
                stored,
                BinaryPrimitives.ReadUInt32LittleEndian(head[0xC..]),
                BinaryPrimitives.ReadUInt32LittleEndian(head[0x10..]),
                0x14 + count * 2 * word);
            result = new FlagRange[count];
            long offset = PageSize;
            for (int i = 0; i < count; i++)
            {
                int at = 0x14 + i * 2 * word;
                ulong start = ReadWord(head[at..], word);
                ulong end = ReadWord(head[(at + word)..], word);
                result[i] = new FlagRange(start, end, offset);
                offset += (long)(end - start) * 4;
            }
        }
        else if (head[0] == (byte)'V' && head[1] == (byte)'a' && head[3] == 0)
        {
            int count = BinaryPrimitives.ReadUInt16LittleEndian(head[4..]);
            CheckCount(count, 8, 3 * word, head.Length);
            header = new Id1Header(magic, 0, (uint)count, 0, BinaryPrimitives.ReadUInt16LittleEndian(head[6..]), 8 + count * 3 * word);
            result = new FlagRange[count];
            for (int i = 0; i < count; i++)
            {
                int at = 8 + i * 3 * word;
                result[i] = new FlagRange(ReadWord(head[at..], word), ReadWord(head[(at + word)..], word), (long)ReadWord(head[(at + 2 * word)..], word));
            }
        }
        else
        {
            throw new InvalidDataException("unknown ID1 magic");
        }
        foreach (var r in result)
        {
            if (r.End < r.Start || r.Offset + (long)(r.End - r.Start) * 4 > section.Length)
                throw new InvalidDataException($"ID1 range 0x{r.Start:X}-0x{r.End:X} outside the section");
        }
        Array.Sort(result, static (a, b) => a.Start.CompareTo(b.Start));
        return result;
    }

    private static void CheckCount(int count, int first, int size, int available)
    {
        if (count < 0 || first + (long)count * size > available)
            throw new InvalidDataException("ID1 range count exceeds the header page");
    }

    private static ulong ReadWord(ReadOnlySpan<byte> b, int word) =>
        word == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(b) : BinaryPrimitives.ReadUInt32LittleEndian(b);

    // Magic, two range lists (dd count, then ea start delta and ea length each; the running
    // address moves to each range end), then entries of ea delta, dd flags, ea length until the
    // running address is all ones.
    private static SparseFlags[] ReadSparse(Section? section, int word, out Id2Layout? layout)
    {
        layout = null;
        if (section is null || section.Length < 9 || section.Length > int.MaxValue)
            return [];
        var data = section.AsSpan();
        if (!data[..9].SequenceEqual(Id2Magic))
            throw new InvalidDataException("bad ID2 magic");
        var r = new PackedReader(data[9..]);
        var first = ReadRangeList(ref r, word);
        var second = ReadRangeList(ref r, word);
        ulong mask = word == 8 ? ulong.MaxValue : uint.MaxValue;
        var entries = new List<SparseFlags>();
        ulong address = 0;
        while (!r.IsAtEnd)
        {
            address = (address + r.ReadEa(word)) & mask;
            if (address == mask)
                break;
            uint flags = r.ReadDd();
            ulong length = r.ReadEa(word);
            entries.Add(new SparseFlags(address, flags, length));
        }
        layout = new Id2Layout(first, second, 9 + r.Position);
        return [.. entries];
    }

    private static AddressRange[] ReadRangeList(ref PackedReader r, int word)
    {
        uint n = r.ReadDd();
        if (n > r.Remaining / 2)
            throw new InvalidDataException("ID2 range count exceeds the section");
        var list = new AddressRange[n];
        ulong address = 0;
        for (uint i = 0; i < n; i++)
        {
            ulong start = address + r.ReadEa(word);
            address = start + r.ReadEa(word);
            list[i] = new AddressRange(start, address);
        }
        return list;
    }
}

/// <summary>Bits of an ID1 flag word (spec: Flag word).</summary>
public static class ByteFlags
{
    public const uint ValueMask = 0x000000FF;
    public const uint HasValue = 0x00000100;
    public const uint ClassMask = 0x00000600;
    public const uint ClassUnknown = 0x00000000;
    public const uint ClassTail = 0x00000200;
    public const uint ClassData = 0x00000400;
    public const uint ClassCode = 0x00000600;
    public const uint HasComment = 0x00000800;
    public const uint HasXrefs = 0x00001000;
    public const uint HasExtraLines = 0x00002000;
    public const uint HasName = 0x00004000;
    public const uint HasDummyName = 0x00008000;
    public const uint FlowFromPrevious = 0x00010000;
    public const uint FunctionStart = 0x10000000;
    public const uint DataTypeMask = 0xF0000000;

    public static bool IsCode(uint flags) => (flags & ClassMask) == ClassCode;
    public static bool IsData(uint flags) => (flags & ClassMask) == ClassData;
    public static bool IsTail(uint flags) => (flags & ClassMask) == ClassTail;
    public static bool IsHead(uint flags) => (flags & ClassMask) is ClassCode or ClassData;

    /// <summary>Byte value, when <see cref="HasValue"/> is set.</summary>
    public static bool TryGetByte(uint flags, out byte value)
    {
        value = (byte)flags;
        return (flags & HasValue) != 0;
    }

    /// <summary>Operand type nibble (0 void, 1 hex, 2 decimal, ... 0xD custom) of operand 0 or 1.</summary>
    public static int GetOperandType(uint flags, int operand) => (int)(flags >> (20 + 4 * operand)) & 0xF;
}
