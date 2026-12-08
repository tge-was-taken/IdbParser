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

    // aflags bit: the address also has a local name, so FF_NAME stays when the global name goes.
    private const ulong LocalNameFlag = 0x4000;
    private const ulong AflagsIndex = 8;
    private const string NameTreeNode = "$ dirtree/names";

    private readonly NetnodeStore store;
    private readonly Section? nam;
    private readonly ulong netDelta;
    private readonly Func<FlagTable> getFlags;
    private readonly long dataOffset;
    private readonly long count;
    private readonly NamHeader header;
    private SortedSet<ulong>? added;
    private SortedSet<ulong>? removed;
    private ListEdits? listEdits;
    private readonly bool foldersReadable;
    private DirTree? nameTree;
    private int nameTreeVersion;

    internal NameTable(NetnodeStore store, Section? nam, ulong netDelta, Func<FlagTable> getFlags, bool foldersReadable)
    {
        this.store = store;
        this.foldersReadable = foldersReadable;
        this.nam = nam;
        this.netDelta = netDelta;
        this.getFlags = getFlags;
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

    /// <summary>Number of named addresses in the NAM list, edits included.</summary>
    public long Count => count + (added?.Count ?? 0) - (removed?.Count ?? 0);

    /// <summary>The NAM list was changed since open.</summary>
    internal bool HasEdits => added is not null;

    /// <summary>Named addresses of the NAM list (names shown in IDA's names list), ascending, edits included.</summary>
    public NamedAddressEnumerator EnumerateAddresses() => EnumerateAddresses(0);

    /// <summary>Listed addresses from <paramref name="first"/> on.</summary>
    internal NamedAddressEnumerator EnumerateAddresses(ulong first)
    {
        long start = first == 0 ? 0 : FindStored(first, out _);
        int word = store.WordSize;
        var edits = GetListEdits();
        return new(nam, dataOffset + start * word, count - start, word, edits?.Added, edits?.Removed, first);
    }

    /// <summary>Whether <paramref name="ea"/> is in the NAM list.</summary>
    public bool IsListed(ulong ea)
    {
        if (added is not null && added.Contains(ea))
            return true;
        if (removed is not null && removed.Contains(ea))
            return false;
        FindStored(ea, out bool found);
        return found;
    }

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

    /// <summary>
    /// Sets the name of <paramref name="ea"/> (a user name in IDA's terms) and lists it in NAM.
    /// Sets FF_NAME and clears FF_LABL in the flags. Names over 511 bytes are stored as long names.
    /// The address goes to the root of the names folder tree, also when it is in another folder
    /// already (IDA's set_name does the same). Throws when the name is used by another address or
    /// <paramref name="ea"/> has no flags or is a tail byte.
    /// </summary>
    public void SetName(ulong ea, ReadOnlySpan<byte> name)
    {
        if (name.IsEmpty || name.Contains((byte)0))
            throw new ArgumentException("name is empty or has a NUL byte", nameof(name));
        var flags = getFlags();
        if (!flags.TryGetFlags(ea, out uint current) || ByteFlags.IsTail(current))
            throw new InvalidOperationException($"0x{ea:X} is not an item head");
        var node = store.GetNode(ea + netDelta);
        bool wasListed = IsListed(ea);
        bool same = wasListed && node.TryGetResolvedName(out var oldName) && oldName.SequenceEqual(name);
        node.SetName(name);
        flags.UpdateFlags(ea, ByteFlags.HasDummyName, ByteFlags.HasName);
        SetListed(ea, true);
        if (!same)
            UpdateNameTree(ea, true, !wasListed);
    }

    public void SetName(ulong ea, string name) => SetName(ea, Encoding.UTF8.GetBytes(name));

    /// <summary>
    /// Deletes the name of <paramref name="ea"/>, its NAM entry and its names folder tree entries.
    /// FF_NAME stays when the address has a local name; FF_LABL (dummy name) is set when it has
    /// xrefs or starts a function. Returns false when there was no name.
    /// </summary>
    public bool DeleteName(ulong ea)
    {
        var node = store.GetNode(ea + netDelta);
        if (!node.TryGetName(out _))
            return false;
        node.DeleteName();
        var flags = getFlags();
        if (flags.TryGetFlags(ea, out uint current))
        {
            uint clear = ByteFlags.HasName | ByteFlags.HasDummyName;
            if ((node.GetAltval(AflagsIndex) & LocalNameFlag) != 0)
                clear &= ~ByteFlags.HasName;
            bool dummy = (current & ByteFlags.HasXrefs) != 0 || (ByteFlags.IsCode(current) && (current & ByteFlags.FunctionStart) != 0);
            flags.UpdateFlags(ea, clear, dummy ? ByteFlags.HasDummyName : 0);
        }
        bool wasListed = IsListed(ea);
        SetListed(ea, false);
        UpdateNameTree(ea, false, wasListed);
        return true;
    }

    private void SetListed(ulong ea, bool listed)
    {
        if (IsListed(ea) == listed)
            return;
        FindStored(ea, out bool stored);
        added ??= [];
        removed ??= [];
        if (listed == stored)
        {
            added.Remove(ea);
            removed.Remove(ea);
        }
        else if (listed)
        {
            added.Add(ea);
        }
        else
        {
            removed.Add(ea);
        }
        listEdits = null;
    }

    // IDA does not sync the names folder tree with NAM on load. A tree in a form not read here is
    // deleted on a NAM change instead; IDA rebuilds it from NAM, without user folders.
    private void UpdateNameTree(ulong ea, bool listed, bool listChanged)
    {
        if (!store.TryGetNode(NameTreeNode, out var node))
            return;
        if (nameTree is null || nameTreeVersion != store.ChangeVersion)
        {
            if (!foldersReadable || !DirTree.TryLoad(node, out nameTree))
            {
                nameTree = null;
                if (listChanged)
                    node.Delete();
                return;
            }
        }
        if (listed)
            nameTree.AddToRoot(ea);
        else
            nameTree.Remove(ea);
        nameTree.Save();
        nameTreeVersion = store.ChangeVersion;
    }

    private ListEdits? GetListEdits()
    {
        if (added is null)
            return null;
        return listEdits ??= new ListEdits([.. added], [.. removed!]);
    }

    // Index of the first stored address >= ea.
    private long FindStored(ulong ea, out bool found)
    {
        int word = store.WordSize;
        long lo = 0, hi = count - 1;
        while (lo <= hi)
        {
            long mid = (lo + hi) >>> 1;
            if (ReadWord(nam!.GetSpan(dataOffset + mid * word, word), word) < ea)
                lo = mid + 1;
            else
                hi = mid - 1;
        }
        found = lo < count && ReadWord(nam!.GetSpan(dataOffset + lo * word, word), word) == ea;
        return lo;
    }

    private sealed record ListEdits(ulong[] Added, ulong[] Removed);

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
    private readonly ulong[]? added;
    private readonly ulong[]? removed;
    private ReadOnlySpan<byte> batch;
    private long next;
    private int nextAdded;
    private int nextRemoved;
    private bool hasStored;
    private ulong stored;

    internal NamedAddressEnumerator(Section? nam, long offset, long count, int word, ulong[]? added, ulong[]? removed, ulong first)
    {
        this.nam = nam;
        this.offset = offset;
        this.count = count;
        this.word = word;
        this.added = added;
        this.removed = removed;
        if (added is not null && first != 0)
        {
            nextAdded = LowerBound(added, first);
            nextRemoved = LowerBound(removed!, first);
        }
    }

    private static int LowerBound(ulong[] values, ulong value)
    {
        int index = Array.BinarySearch(values, value);
        return index >= 0 ? index : ~index;
    }

    public readonly NamedAddressEnumerator GetEnumerator() => this;

    public ulong Current { get; private set; }

    public bool MoveNext()
    {
        if (added is null)
        {
            if (!TryReadStored(out ulong value))
                return false;
            Current = value;
            return true;
        }
        if (!hasStored)
            hasStored = TryReadListed(out stored);
        bool hasAdded = nextAdded < added.Length;
        if (!hasStored && !hasAdded)
            return false;
        if (hasAdded && (!hasStored || added[nextAdded] < stored))
        {
            Current = added[nextAdded++];
            return true;
        }
        Current = stored;
        hasStored = false;
        return true;
    }

    // Next stored address that is not removed.
    private bool TryReadListed(out ulong value)
    {
        while (TryReadStored(out value))
        {
            while (nextRemoved < removed!.Length && removed[nextRemoved] < value)
                nextRemoved++;
            if (nextRemoved < removed.Length && removed[nextRemoved] == value)
                continue;
            return true;
        }
        return false;
    }

    private bool TryReadStored(out ulong value)
    {
        if (next >= count)
        {
            value = 0;
            return false;
        }
        if (batch.IsEmpty)
        {
            long n = Math.Min(Batch, count - next);
            batch = nam!.GetSpan(offset + next * word, (int)n * word);
        }
        value = NameTable.ReadWord(batch, word);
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
