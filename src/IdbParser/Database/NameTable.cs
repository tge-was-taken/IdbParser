using System.Buffers.Binary;
using System.Text;
using IdbParser.Netnodes;

namespace IdbParser.Database;

/// <summary>
/// NAM section header (spec: NAM). <see cref="NonEmpty"/> and <see cref="Unknown0C"/> exist in the
/// VA* form only; the Va* form stores <see cref="PageSize"/>, VA* implies 0x2000.
/// </summary>
public readonly record struct NamHeader(
    uint Magic,
    uint Version,
    uint NonEmpty,
    uint Unknown0C,
    ulong PageCount,
    uint Reserved,
    ulong StoredCount,
    uint PageSize,
    int Length)
{
    public bool IsVaStar => Magic == NameTable.VaStarMagic;
}

/// <summary>
/// Names of addresses: the NAM section lists named addresses in order, the name itself is the
/// 'N' tag of the address node (spec: Names and comments, NAM).
/// </summary>
public sealed class NameTable
{
    private const int VaStarPageSize = 0x2000;
    internal const uint VaStarMagic = 0x002A4156;

    private readonly NetnodeStore store;
    private readonly Section? nam;
    private readonly ulong netDelta;
    private readonly long dataOffset;
    private readonly long count;
    private readonly NamHeader header;

    internal NameTable(NetnodeStore store, Section? nam, ulong netDelta)
    {
        this.store = store;
        this.nam = nam;
        this.netDelta = netDelta;
        if (nam is not null)
        {
            header = ReadHeader(nam, store.WordSize);
            dataOffset = header.PageSize;
            count = store.WordSize == 8 ? (long)(header.StoredCount / 2) : (long)header.StoredCount;
            if (count < 0 || dataOffset + count * store.WordSize > nam.Length)
                throw new InvalidDataException("NAM name count exceeds the section");
        }
    }

    /// <summary>Header fields as stored; default when the database has no NAM section.</summary>
    public NamHeader Header => header;

    /// <summary>Number of named addresses in the NAM section.</summary>
    public long Count => count;

    /// <summary>Named addresses from the NAM section, ascending.</summary>
    public NamedAddressEnumerator EnumerateAddresses() => new(nam, dataOffset, count, store.WordSize);

    /// <summary>Addresses <paramref name="start"/> to <paramref name="start"/> + <paramref name="length"/> - 1 in NAM order.</summary>
    internal NamedAddressEnumerator EnumerateAddresses(long start, long length) =>
        new(nam, dataOffset + start * store.WordSize, Math.Min(length, count - start), store.WordSize);

    /// <summary>(address, name) for each NAM address.</summary>
    public NameEnumerator GetEnumerator() => new(this, EnumerateAddresses());

    /// <summary>Raw name bytes of an address, without a trailing NUL. Long names are copied.</summary>
    public bool TryGetName(ulong ea, out ReadOnlySpan<byte> name) => store.GetNode(ea + netDelta).TryGetResolvedName(out name);

    public string? GetName(ulong ea) => TryGetName(ea, out var name) ? Encoding.UTF8.GetString(name) : null;

    /// <summary>Address of a name, via the 'N' + name key.</summary>
    public bool TryGetAddress(string name, out ulong ea)
    {
        bool found = store.TryGetNodeId(name, out ulong id);
        ea = id - netDelta;
        return found && id < store.InternalNodeBase;
    }

    // VA*: magic, u32 3, u32 0/1, u32 0x800, word page count, u32 0, word count; data at 0x2000.
    // Va0..Va4: magic, u16 1, word page count, u16 0, word count, u32 page size; data at page size.
    // IDA2 files store twice the name count.
    private static NamHeader ReadHeader(Section nam, int word)
    {
        var head = nam.GetSpan(0, (int)Math.Min(nam.Length, 64));
        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(head);
        if (magic == VaStarMagic)
        {
            int pages = 0x10;
            int reserved = pages + word;
            int count = reserved + 4;
            return new NamHeader(
                magic,
                BinaryPrimitives.ReadUInt32LittleEndian(head[4..]),
                BinaryPrimitives.ReadUInt32LittleEndian(head[8..]),
                BinaryPrimitives.ReadUInt32LittleEndian(head[0xC..]),
                ReadWord(head[pages..], word),
                BinaryPrimitives.ReadUInt32LittleEndian(head[reserved..]),
                ReadWord(head[count..], word),
                VaStarPageSize,
                count + word);
        }
        if (head[0] == (byte)'V' && head[1] == (byte)'a' && head[3] == 0)
        {
            int pages = 6;
            int reserved = pages + word;
            int count = reserved + 2;
            int pageSize = count + word;
            return new NamHeader(
                magic,
                BinaryPrimitives.ReadUInt16LittleEndian(head[4..]),
                0,
                0,
                ReadWord(head[pages..], word),
                BinaryPrimitives.ReadUInt16LittleEndian(head[reserved..]),
                ReadWord(head[count..], word),
                BinaryPrimitives.ReadUInt32LittleEndian(head[pageSize..]),
                pageSize + 4);
        }
        throw new InvalidDataException("unknown NAM magic");
    }

    internal static ulong ReadWord(ReadOnlySpan<byte> b, int word) =>
        word == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(b) : BinaryPrimitives.ReadUInt32LittleEndian(b);
}

public ref struct NamedAddressEnumerator
{
    private const int Batch = 4096;

    private readonly Section? nam;
    private readonly long offset;
    private readonly long count;
    private readonly int word;
    private ReadOnlySpan<byte> batch;
    private long next;

    internal NamedAddressEnumerator(Section? nam, long offset, long count, int word)
    {
        this.nam = nam;
        this.offset = offset;
        this.count = count;
        this.word = word;
    }

    public readonly NamedAddressEnumerator GetEnumerator() => this;

    public ulong Current { get; private set; }

    public bool MoveNext()
    {
        if (next >= count)
            return false;
        if (batch.IsEmpty)
        {
            long n = Math.Min(Batch, count - next);
            batch = nam!.GetSpan(offset + next * word, (int)n * word);
        }
        Current = NameTable.ReadWord(batch, word);
        batch = batch[word..];
        next++;
        return true;
    }
}

public readonly ref struct NamedAddress(ulong address, ReadOnlySpan<byte> name)
{
    public ulong Address { get; } = address;

    /// <summary>UTF-8 name bytes; empty when the NAM entry has no name record.</summary>
    public ReadOnlySpan<byte> Name { get; } = name;

    public string GetName() => Encoding.UTF8.GetString(Name);
}

public ref struct NameEnumerator
{
    private readonly NameTable table;
    private NamedAddressEnumerator addresses;
    private ReadOnlySpan<byte> name;

    internal NameEnumerator(NameTable table, NamedAddressEnumerator addresses)
    {
        this.table = table;
        this.addresses = addresses;
    }

    public readonly NameEnumerator GetEnumerator() => this;

    public readonly NamedAddress Current => new(addresses.Current, name);

    public bool MoveNext()
    {
        if (!addresses.MoveNext())
            return false;
        if (!table.TryGetName(addresses.Current, out name))
            name = default;
        return true;
    }
}
