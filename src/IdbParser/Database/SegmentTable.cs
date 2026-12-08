using System.Runtime.CompilerServices;
using System.Text;
using IdbParser.Netnodes;

namespace IdbParser.Database;

/// <summary>One '$ segs' record (spec: Segments).</summary>
public readonly record struct Segment(
    ulong Start,
    ulong End,
    ulong NameId,
    ulong ClassId,
    ulong OrgBase,
    uint Flags,
    uint Align,
    uint Combination,
    uint Permissions,
    uint Bitness,
    uint Type,
    ulong Selector,
    uint Color)
{
    /// <summary>Default segment register values as stored; <see cref="DefaultRegisterCount"/> of them are present.</summary>
    public SegmentRegisters DefaultRegisters { get; init; }

    public int DefaultRegisterCount { get; init; }

    /// <summary>False when the record ends before the color field; <see cref="Color"/> is then uint.MaxValue.</summary>
    public bool HasColor { get; init; }

    /// <summary>Bytes of the record consumed by the decoder; the rest of the raw value is not understood.</summary>
    public int DecodedLength { get; init; }

    /// <summary>Addressing width in bits: 16, 32 or 64.</summary>
    public int AddressBits => Bitness switch
    {
        0 => 16,
        1 => 32,
        _ => 64,
    };
}

[InlineArray(16)]
public struct SegmentRegisters : IEquatable<SegmentRegisters>
{
    private ulong element;

    public readonly bool Equals(SegmentRegisters other) =>
        ((ReadOnlySpan<ulong>)this).SequenceEqual(other);

    public override readonly bool Equals(object? obj) => obj is SegmentRegisters other && Equals(other);

    public override readonly int GetHashCode() => this[0].GetHashCode();
}

/// <summary>Segments from the '$ segs' netnode; names from '$ segstrings' or, in old databases, name nodes.</summary>
public sealed partial class SegmentTable
{
    private readonly NetnodeStore store;
    private readonly NamedNode segsLookup;
    private readonly NamedNode stringsLookup;
    private readonly IdbFile? owner;

    internal SegmentTable(NetnodeStore store, IdbFile? owner = null)
    {
        this.store = store;
        this.owner = owner;
        segsLookup = new NamedNode(store, "$ segs");
        stringsLookup = new NamedNode(store, "$ segstrings");
    }

    private Netnode segs => segsLookup.Get();

    private Netnode strings => stringsLookup.Get();

    public bool IsPresent => !segs.IsDefault;

    public SegmentEnumerator GetEnumerator() =>
        segs.IsDefault ? default : new SegmentEnumerator(segs.EnumerateTag(NetnodeTag.Sup), store.WordSize);

    public int Count
    {
        get
        {
            int count = 0;
            foreach (var _ in this)
                count++;
            return count;
        }
    }

    /// <summary>Segment that contains <paramref name="ea"/>.</summary>
    public bool TryFind(ulong ea, out Segment segment)
    {
        segment = default;
        if (segs.IsDefault)
            return false;
        ulong next = ea + 1;
        if (next == 0 ? !segs.TryGetLastIndex(NetnodeTag.Sup, out ulong start) : !segs.TryGetPrevIndex(NetnodeTag.Sup, next, out start))
            return false;
        if (!segs.TryGetSupval(start, out var value) || !TryParse(value, store.WordSize, out segment))
            return false;
        return ea < segment.End;
    }

    /// <summary>Stored '$ segs' record of the segment at <paramref name="start"/>.</summary>
    public bool TryGetRaw(ulong start, out ReadOnlySpan<byte> raw)
    {
        raw = default;
        return !segs.IsDefault && segs.TryGetSupval(start, out raw);
    }

    public string? GetName(in Segment segment) => GetString(segment.NameId);

    public string? GetClass(in Segment segment) => GetString(segment.ClassId);

    internal int GetMaxBitness()
    {
        uint max = 0;
        bool any = false;
        foreach (var segment in this)
        {
            any = true;
            max = Math.Max(max, segment.Bitness);
        }
        return !any ? 32 : max switch
        {
            0 => 16,
            1 => 32,
            _ => 64,
        };
    }

    /// <summary>
    /// Segment string by id. '$ segstrings' S records hold dd first id, dd end id, then dd length +
    /// bytes per id. Without that node the id is a node whose name is the string.
    /// </summary>
    public string? GetString(ulong id)
    {
        if (id == 0)
            return null;
        if (strings.IsDefault)
            return store.GetNode(store.InternalNodeBase | id).GetName();
        foreach (var record in strings.EnumerateTag(NetnodeTag.Sup))
        {
            var reader = new PackedReader(record.Value);
            uint first = reader.ReadDd();
            uint end = reader.ReadDd();
            if (id < first || id >= end)
                continue;
            for (uint current = first; current < end && !reader.IsAtEnd; current++)
            {
                int length = (int)reader.ReadDd();
                if (length > reader.Remaining)
                    return null;
                if (current == id)
                    return Encoding.UTF8.GetString(record.Value.Slice(reader.Position, length));
                reader.Skip(length);
            }
        }
        return null;
    }

    internal static bool TryParse(ReadOnlySpan<byte> value, int word, out Segment segment)
    {
        segment = default;
        try
        {
            var r = new PackedReader(value);
            ulong start = r.ReadEa(word);
            ulong size = r.ReadEa(word);
            ulong name = r.ReadEa(word);
            ulong cls = r.ReadEa(word);
            ulong orgBase = r.ReadEa(word);
            uint flags = r.ReadDd();
            uint align = r.ReadDd();
            uint comb = r.ReadDd();
            uint perm = r.ReadDd();
            uint bitness = r.ReadDd();
            uint type = r.ReadDd();
            ulong selector = r.ReadEa(word);
            var registers = new SegmentRegisters();
            int count = 0;
            for (; count < 16 && !r.IsAtEnd; count++)
                registers[count] = r.ReadEa(word);
            bool hasColor = !r.IsAtEnd;
            uint color = hasColor ? r.ReadDd() : 0;
            segment = new Segment(start, start + size, name, cls, orgBase, flags, align, comb, perm, bitness, type, selector, color - 1)
            {
                DefaultRegisters = registers,
                DefaultRegisterCount = count,
                HasColor = hasColor,
                DecodedLength = r.Position,
            };
            return true;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }
}

public ref struct SegmentEnumerator
{
    private NetnodeEnumerator inner;
    private readonly int wordSize;
    private readonly bool active;

    internal SegmentEnumerator(NetnodeEnumerator inner, int wordSize)
    {
        this.inner = inner;
        this.wordSize = wordSize;
        active = true;
    }

    public readonly SegmentEnumerator GetEnumerator() => this;

    public Segment Current { get; private set; }

    /// <summary>Stored record of <see cref="Current"/>.</summary>
    public readonly ReadOnlySpan<byte> CurrentRaw => inner.Current.Value;

    public bool MoveNext()
    {
        if (!active)
            return false;
        while (inner.MoveNext())
        {
            var record = inner.Current;
            if (record.HasIndex && SegmentTable.TryParse(record.Value, wordSize, out var segment))
            {
                Current = segment;
                return true;
            }
        }
        return false;
    }

    public void Dispose() => inner.Dispose();
}
