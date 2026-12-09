using System.Buffers.Binary;
using System.Text;

namespace IdbParser.Til;

public enum StorageClass : byte
{
    Unknown = 0,
    Typedef = 1,
    Extern = 2,
    Static = 3,
    Register = 4,
    Auto = 5,
    Friend = 6,
    Virtual = 7,
}

/// <summary>
/// One symbol or type record. Spans point into the bucket and stay valid while the
/// <see cref="TilFile"/> is open.
/// </summary>
public readonly ref struct TilEntry
{
    internal TilEntry(int index, ulong ordinal, ReadOnlySpan<byte> name, ReadOnlySpan<byte> type, ReadOnlySpan<byte> comment,
        ReadOnlySpan<byte> fieldNames, ReadOnlySpan<byte> fieldComments, StorageClass storageClass, uint flags, ReadOnlySpan<byte> raw)
    {
        Flags = flags;
        Raw = raw;
        Index = index;
        Ordinal = ordinal;
        Name = name;
        TypeString = type;
        Comment = comment;
        FieldNames = fieldNames;
        FieldComments = fieldComments;
        StorageClass = storageClass;
    }

    /// <summary>Position in the bucket.</summary>
    public int Index { get; }

    /// <summary>Leading u32: 0x7FFFFFFF or 0xFFFFFFFF (wide ordinal), or 0x7FFFFFFE for an opaque entry.</summary>
    public uint Flags { get; }

    /// <summary>The whole stored entry, flags included.</summary>
    public ReadOnlySpan<byte> Raw { get; }

    /// <summary>Length-prefixed entry (flags 0x7FFFFFFE): no fields are decoded, only <see cref="Raw"/>.</summary>
    public bool IsOpaque => Flags == TilBucket.LengthPrefixedFlag;
    public ulong Ordinal { get; }
    public ReadOnlySpan<byte> Name { get; }

    /// <summary>Serialized type (type_t bytes), without the trailing NUL.</summary>
    public ReadOnlySpan<byte> TypeString { get; }
    public ReadOnlySpan<byte> Comment { get; }

    /// <summary>Member and argument names: dt-length strings.</summary>
    public ReadOnlySpan<byte> FieldNames { get; }
    public ReadOnlySpan<byte> FieldComments { get; }
    public StorageClass StorageClass { get; }

    public string GetName() => Encoding.UTF8.GetString(Name);
}

/// <summary>Macro record; value bytes >= 0x80 refer to parameter (byte &amp; 0x7F).</summary>
public readonly ref struct TilMacro(ReadOnlySpan<byte> name, ushort flags, ReadOnlySpan<byte> value)
{
    /// <summary>Stored u16: parameter count in the low byte, 0x100 when the macro takes parameters.</summary>
    public ushort Flags { get; } = flags;

    public ReadOnlySpan<byte> Name { get; } = name;
    public bool HasParameters => (Flags & 0x100) != 0;
    public int ParameterCount => Flags & 0xFF;
    public ReadOnlySpan<byte> Value { get; } = value;

    public string GetName() => Encoding.UTF8.GetString(Name);
}

/// <summary>
/// Entries of one bucket (symbols, types or macros). The entry offsets are found on first use;
/// nothing else is decoded until asked.
/// </summary>
public sealed unsafe class TilBucket
{
    internal const uint LengthPrefixedFlag = 0x7FFFFFFE;

    private readonly byte* data;
    private readonly int length;
    private readonly bool wideOrdinals;
    private readonly bool isMacros;
    private readonly byte[]? owner;
    private int[]? offsets;
    private int[]? sortedByName;

    private readonly byte* packed;
    private readonly int packedLength;

    internal TilBucket(byte* data, int length, int count, bool wideOrdinals, bool isMacros, byte[]? owner = null, byte* packed = null, int packedLength = 0)
    {
        this.packed = packed;
        this.packedLength = packedLength;
        this.owner = owner;
        this.data = data;
        this.length = length;
        Count = count;
        this.wideOrdinals = wideOrdinals;
        this.isMacros = isMacros;
    }

    internal static TilBucket Empty { get; } = new(null, 0, 0, false, false);

    public int Count { get; }

    /// <summary>Entries with flags 0xFFFFFFFF store a u64 ordinal (TIL format 0x12 and later); otherwise u32.</summary>
    public bool HasWideOrdinals => wideOrdinals;

    /// <summary>Uncompressed size of the entries in bytes, as stored in the bucket header.</summary>
    public int Size => length;

    /// <summary>The bucket was stored zlib-compressed (TIL flag Zip).</summary>
    public bool IsCompressed => packed is not null;

    /// <summary>Stored zlib stream of a compressed bucket; empty otherwise.</summary>
    public ReadOnlySpan<byte> CompressedBytes => new(packed, packedLength);

    /// <summary>The entries as stored (after decompression).</summary>
    public ReadOnlySpan<byte> Bytes => Span;

    private ReadOnlySpan<byte> Span => new(data, length);

    public TilEntry this[int index]
    {
        get
        {
            var span = Span;
            int pos = GetOffsets()[index];
            return ReadEntry(span, ref pos, index);
        }
    }

    public ReadOnlySpan<byte> GetName(int index)
    {
        var span = Span;
        int pos = GetOffsets()[index] + (isMacros ? 0 : 4);
        return ReadCString(span, ref pos);
    }

    public TilMacro GetMacro(int index)
    {
        var span = Span;
        int pos = GetOffsets()[index];
        var name = ReadCString(span, ref pos);
        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(pos, 2));
        pos += 2;
        var value = ReadCString(span, ref pos);
        return new TilMacro(name, flags, value);
    }

    public Enumerator GetEnumerator() => new(this);

    /// <summary>Index of the entry named <paramref name="name"/>, or -1.</summary>
    public int IndexOf(ReadOnlySpan<byte> name)
    {
        int[] sorted = GetSortedByName();
        int lo = 0, hi = sorted.Length - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) >>> 1;
            int c = GetName(sorted[mid]).SequenceCompareTo(name);
            if (c == 0)
                return sorted[mid];
            if (c < 0)
                lo = mid + 1;
            else
                hi = mid - 1;
        }
        return -1;
    }

    public int IndexOf(string name)
    {
        Span<byte> buffer = name.Length <= 256 ? stackalloc byte[name.Length * 3] : new byte[Encoding.UTF8.GetMaxByteCount(name.Length)];
        int n = Encoding.UTF8.GetBytes(name, buffer);
        return IndexOf(buffer[..n]);
    }

    private int[] GetSortedByName()
    {
        if (sortedByName is not null)
            return sortedByName;
        int[] order = new int[Count];
        bool sorted = true;
        for (int i = 0; i < order.Length; i++)
        {
            order[i] = i;
            if (sorted && i > 0 && GetName(i - 1).SequenceCompareTo(GetName(i)) > 0)
                sorted = false;
        }
        if (!sorted)
            Array.Sort(order, (a, b) => GetName(a).SequenceCompareTo(GetName(b)));
        return sortedByName = order;
    }

    /// <summary>Entries from the start that read without error, at most <paramref name="limit"/>; returns their byte length.</summary>
    internal int GetReadablePrefix(int limit, out int count)
    {
        var span = Span;
        int pos = 0;
        count = 0;
        while (count < limit && pos < span.Length)
        {
            int next = pos;
            try
            {
                if (isMacros)
                {
                    ReadCString(span, ref next);
                    next += 2;
                    if (next > span.Length)
                        break;
                    ReadCString(span, ref next);
                }
                else
                {
                    ReadEntry(span, ref next, count);
                }
            }
            catch (Exception e) when (e is InvalidDataException or ArgumentOutOfRangeException or IndexOutOfRangeException)
            {
                break;
            }
            pos = next;
            count++;
        }
        return pos;
    }

    private int[] GetOffsets()
    {
        if (offsets is not null)
            return offsets;
        var span = Span;
        int[] result = new int[Count];
        int pos = 0;
        for (int i = 0; i < result.Length; i++)
        {
            result[i] = pos;
            if (isMacros)
            {
                ReadCString(span, ref pos);
                pos += 2;
                ReadCString(span, ref pos);
            }
            else
            {
                ReadEntry(span, ref pos, i);
            }
        }
        return offsets = result;
    }

    private TilEntry ReadEntry(ReadOnlySpan<byte> span, scoped ref int pos, int index)
    {
        int start = pos;
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(pos, 4));
        pos += 4;
        if (flags == LengthPrefixedFlag)
        {
            int size = (int)BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(pos, 4));
            pos += 4 + size;
            return new TilEntry(index, 0, default, default, default, default, default, StorageClass.Unknown, flags, span[start..pos]);
        }
        if (flags is not 0x7FFFFFFF and not 0xFFFFFFFF)
            throw new InvalidDataException($"TIL entry {index}: unknown flags 0x{flags:X8}");
        var name = ReadCString(span, ref pos);
        ulong ordinal;
        if (wideOrdinals && (flags & 0x80000000) != 0)
        {
            ordinal = BinaryPrimitives.ReadUInt64LittleEndian(span.Slice(pos, 8));
            pos += 8;
        }
        else
        {
            ordinal = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(pos, 4));
            pos += 4;
        }
        var type = ReadCString(span, ref pos);
        var comment = ReadCString(span, ref pos);
        var fields = ReadCString(span, ref pos);
        var fieldComments = ReadCString(span, ref pos);
        var storage = (StorageClass)span[pos++];
        return new TilEntry(index, ordinal, name, type, comment, fields, fieldComments, storage, flags, span[start..pos]);
    }

    private static ReadOnlySpan<byte> ReadCString(ReadOnlySpan<byte> span, scoped ref int pos)
    {
        int n = span[pos..].IndexOf((byte)0);
        if (n < 0)
            throw new InvalidDataException("TIL string without terminator");
        var result = span.Slice(pos, n);
        pos += n + 1;
        return result;
    }

    public ref struct Enumerator(TilBucket bucket)
    {
        private int index = -1;

        public readonly TilEntry Current => bucket[index];

        public bool MoveNext() => ++index < bucket.Count;
    }
}
