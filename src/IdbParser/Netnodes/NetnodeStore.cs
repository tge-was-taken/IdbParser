using System.Text;
using IdbParser.Id0;

namespace IdbParser.Netnodes;

/// <summary>Netnode access over the ID0 B-tree (spec: ID0 netnode keys).</summary>
public sealed class NetnodeStore
{
    /// <summary>Longest name lookup key; names over 511 bytes are stored as blobs.</summary>
    private const int MaxNameKeyLength = 512;

    internal const ulong LongNameIndexStride = 256;

    private static ReadOnlySpan<byte> MaxNodeKey => "$ MAX NODE"u8;
    private static ReadOnlySpan<byte> MaxLinkKey => "$ MAX LINK"u8;
    private static ReadOnlySpan<byte> NetDescKey => "$ NET DESC"u8;

    // `$ NET DESC`: 8-byte header (1, word size, zeros), then words: root node, long name node,
    // max node, max link.
    private const int NetDescHeaderLength = 8;
    private const int NetDescLongNameNode = 1;
    private const int NetDescMaxNode = 2;

    public NetnodeStore(BTree tree, int wordSize)
    {
        if (wordSize is not (4 or 8))
            throw new ArgumentOutOfRangeException(nameof(wordSize));
        Tree = tree;
        WordSize = wordSize;
    }

    public BTree Tree { get; }

    /// <summary>Bytes per node id and index in keys: 4 for IDA1, 8 for IDA2.</summary>
    public int WordSize { get; }

    /// <summary>Internal (non-address) node ids have the top byte 0xFF.</summary>
    public ulong InternalNodeBase => WordSize == 8 ? 0xFF00_0000_0000_0000 : 0xFF00_0000;

    public ulong WordMask => WordSize == 8 ? ulong.MaxValue : uint.MaxValue;

    public Netnode GetNode(ulong id) => new(this, id & WordMask);

    /// <summary>
    /// Looks up the node id stored under the name key 'N' + name. Names longer than 511 bytes
    /// are keyed by 'N' + 0 + BE name id, so those take a scan over the long names.
    /// </summary>
    public bool TryGetNodeId(scoped ReadOnlySpan<byte> name, out ulong id)
    {
        id = 0;
        if (name.Length + 1 > MaxNameKeyLength)
            return TryGetLongNameNodeId(name, out id);
        Span<byte> key = stackalloc byte[MaxNameKeyLength];
        key[0] = NetnodeKey.NamePrefix;
        name.CopyTo(key[1..]);
        if (!Tree.TryGetValue(key[..(name.Length + 1)], out var value))
            return false;
        id = NetnodeKey.ReadLittleEndian(value);
        return true;
    }

    /// <summary>Id of the root node: found by name, since IDA 5.0 numbers it 0xFF000001 and later versions 0xFF..02.</summary>
    public bool TryGetRootNodeId(out ulong id) => TryGetNodeId("Root Node"u8, out id);

    /// <summary>A name value of 0 + BE word is a reference to a long name blob.</summary>
    public static bool IsLongNameReference(ReadOnlySpan<byte> nameValue, int wordSize) =>
        nameValue.Length == 1 + wordSize && nameValue[0] == 0;

    /// <summary>Long name text: blob on the long name node, tag 'S', starting at index name id * 256.</summary>
    public byte[] GetLongName(ReadOnlySpan<byte> nameReference)
    {
        ulong nameId = NetnodeKey.ReadWord(nameReference[1..], WordSize);
        return GetNode(GetLongNameNodeId()).GetBlob(nameId * LongNameIndexStride, NetnodeTag.Sup);
    }

    public bool TryGetNodeId(string name, out ulong id)
    {
        int max = Encoding.UTF8.GetMaxByteCount(name.Length);
        byte[]? rented = null;
        Span<byte> utf8 = max <= MaxNameKeyLength ? stackalloc byte[MaxNameKeyLength] : (rented = System.Buffers.ArrayPool<byte>.Shared.Rent(max));
        try
        {
            int length = Encoding.UTF8.GetBytes(name, utf8);
            return TryGetNodeId(utf8[..length], out id);
        }
        finally
        {
            if (rented is not null)
                System.Buffers.ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>Changes whenever an ID0 edit is made; tables use it to look up cached nodes again.</summary>
    internal int ChangeVersion => Tree.Overlay?.Version ?? 0;

    public bool TryGetNode(string name, out Netnode node)
    {
        bool found = TryGetNodeId(name, out ulong id);
        node = found ? new Netnode(this, id) : default;
        return found;
    }

    private bool TryGetLongNameNodeId(scoped ReadOnlySpan<byte> name, out ulong id)
    {
        Span<byte> prefix = [NetnodeKey.NamePrefix, 0];
        var longNames = GetNode(GetLongNameNodeId());
        foreach (var record in Tree.EnumeratePrefix(prefix))
        {
            if (record.Key.Length != 2 + WordSize)
                continue;
            ulong nameId = NetnodeKey.ReadWord(record.Key[2..], WordSize);
            var text = Netnode.TrimNul(longNames.GetBlob(nameId * LongNameIndexStride, NetnodeTag.Sup));
            if (text.SequenceEqual(name))
            {
                id = NetnodeKey.ReadLittleEndian(record.Value);
                return true;
            }
        }
        id = 0;
        return false;
    }

    /// <summary>
    /// Allocates an internal node: `$ MAX NODE` holds the last id handed out, so the new id is the
    /// next one without records; `$ MAX NODE` is updated in the overlay.
    /// </summary>
    public Netnode CreateNode()
    {
        if (!Tree.TryGetValue(MaxNodeKey, out var stored))
            throw new InvalidDataException("ID0 has no $ MAX NODE record");
        ulong id = NetnodeKey.ReadLittleEndian(stored);
        Netnode node;
        do
        {
            id = (id + 1) & WordMask;
            if (id < InternalNodeBase)
                throw new InvalidOperationException("internal node ids are exhausted");
            node = GetNode(id);
        }
        while (node.HasAnyRecord());
        SetMaxNode(id);
        return node;
    }

    /// <summary>
    /// Deletes every record of an internal node. When it is the last id handed out, `$ MAX NODE`
    /// steps back by one, so the next node gets the same id (spec: Local type edits).
    /// </summary>
    public void ReleaseNode(ulong id)
    {
        GetNode(id).Delete();
        if (Tree.TryGetValue(MaxNodeKey, out var stored) && NetnodeKey.ReadLittleEndian(stored) == id)
            SetMaxNode(id - 1);
    }

    private void SetMaxNode(ulong id)
    {
        Span<byte> value = stackalloc byte[8];
        int length = Database.RecordWriter.WriteAltval(id, WordSize, value);
        Tree.GetOrCreateOverlay().Set(MaxNodeKey, value[..length]);
        if (Tree.TryGetValue(NetDescKey, out var desc) && desc.Length == NetDescHeaderLength + 4 * WordSize)
        {
            byte[] updated = desc.ToArray();
            value[..WordSize].CopyTo(updated.AsSpan(NetDescHeaderLength + NetDescMaxNode * WordSize));
            Tree.GetOrCreateOverlay().Set(NetDescKey, updated);
        }
    }

    /// <summary>
    /// Node holding long name blobs: the `$ NET DESC` field, else InternalNodeBase. IDA 9 ignores
    /// InternalNodeBase on databases without `$ NET DESC` (spec: long names).
    /// </summary>
    internal ulong GetLongNameNodeId()
    {
        if (Tree.TryGetValue(NetDescKey, out var desc) && desc.Length == NetDescHeaderLength + 4 * WordSize)
            return NetnodeKey.ReadLittleEndian(desc.Slice(NetDescHeaderLength + NetDescLongNameNode * WordSize, WordSize));
        return InternalNodeBase;
    }

    /// <summary>
    /// Long name node for a new long name. A database without `$ NET DESC` gets one with a new
    /// long name node, as IDA 9 writes when it opens such a database.
    /// </summary>
    internal ulong GetOrCreateLongNameNodeId()
    {
        if (Tree.TryGetValue(NetDescKey, out _))
            return GetLongNameNodeId();
        if (!TryGetRootNodeId(out ulong root))
            throw new InvalidDataException("ID0 has no Root Node");
        ulong longNameNode = CreateNode().Id;
        ulong maxLink = Tree.TryGetValue(MaxLinkKey, out var link) ? NetnodeKey.ReadLittleEndian(link) : 0;
        byte[] desc = new byte[NetDescHeaderLength + 4 * WordSize];
        desc[0] = 1;
        desc[1] = (byte)WordSize;
        ulong[] words = [root, longNameNode, longNameNode, maxLink];
        for (int i = 0; i < words.Length; i++)
            Database.RecordWriter.WriteAltval(words[i], WordSize, desc.AsSpan(NetDescHeaderLength + i * WordSize));
        Tree.GetOrCreateOverlay().Set(NetDescKey, desc);
        return longNameNode;
    }

    public Netnode CreateNode(string name)
    {
        var node = CreateNode();
        node.SetName(name);
        return node;
    }

    /// <summary>One more than the highest long name id in use, 0 when there is none.</summary>
    internal ulong GetNextLongNameId()
    {
        Span<byte> key = stackalloc byte[2 + 8];
        key[0] = NetnodeKey.NamePrefix;
        key[1] = 0;
        NetnodeKey.WriteWord(key[2..], WordMask, WordSize);
        var cursor = Tree.RentCursor();
        try
        {
            bool valid = cursor.Seek(key[..(2 + WordSize)], SeekMode.LessOrEqual);
            while (valid && cursor.Key.StartsWith(key[..2]))
            {
                if (cursor.Key.Length == 2 + WordSize)
                    return NetnodeKey.ReadWord(cursor.Key[2..], WordSize) + 1;
                valid = cursor.MovePrev();
            }
            return 0;
        }
        finally
        {
            Tree.ReturnCursor(cursor);
        }
    }

    /// <summary>Ids of all nodes that have at least one record, ascending.</summary>
    public NodeIdEnumerator EnumerateNodeIds() => new(this);

    /// <summary>All 'N' + name records: name and node id, in name order.</summary>
    public NameEnumerator EnumerateNames() => new(Tree.EnumeratePrefix("N"u8));
}

public readonly ref struct NameRecord(ReadOnlySpan<byte> name, ulong id)
{
    public ReadOnlySpan<byte> Name { get; } = name;
    public ulong Id { get; } = id;
}

public ref struct NameEnumerator
{
    private BTreeRangeEnumerator inner;

    internal NameEnumerator(BTreeRangeEnumerator inner) => this.inner = inner;

    public readonly NameEnumerator GetEnumerator() => this;

    public readonly NameRecord Current
    {
        get
        {
            var record = inner.Current;
            return new NameRecord(record.Key[1..], NetnodeKey.ReadLittleEndian(record.Value));
        }
    }

    public bool MoveNext() => inner.MoveNext();

    public void Dispose() => inner.Dispose();
}

/// <summary>Skips from node to node with one seek each, so the cost is per node, not per record.</summary>
public ref struct NodeIdEnumerator
{
    private readonly NetnodeStore store;
    private BTreeCursor? cursor;
    private ulong next;
    private bool done;

    internal NodeIdEnumerator(NetnodeStore store) => this.store = store;

    public readonly NodeIdEnumerator GetEnumerator() => this;

    public ulong Current { get; private set; }

    public bool MoveNext()
    {
        if (done)
            return false;
        cursor ??= store.Tree.RentCursor();
        int word = store.WordSize;
        Span<byte> key = stackalloc byte[9];
        int length = NetnodeKey.WriteNode(key, next, word);
        if (!cursor.SeekForward(key[..length]))
            return Finish();
        var found = cursor.Key;
        if (found.Length < 1 + word || found[0] != NetnodeKey.NodePrefix)
            return Finish();
        Current = NetnodeKey.ReadWord(found[1..], word);
        if (Current == store.WordMask)
            done = true;
        else
            next = Current + 1;
        return true;
    }

    public void Dispose()
    {
        if (cursor is null)
            return;
        store.Tree.ReturnCursor(cursor);
        cursor = null;
    }

    private bool Finish()
    {
        done = true;
        Dispose();
        return false;
    }
}
