using System.Text;
using IdbParser.Id0;

namespace IdbParser.Netnodes;

/// <summary>Netnode access over the ID0 B-tree (spec: ID0 netnode keys).</summary>
public sealed class NetnodeStore
{
    /// <summary>Longest name lookup key; names over 511 bytes are stored as blobs.</summary>
    private const int MaxNameKeyLength = 512;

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

    /// <summary>Looks up the node id stored under the name key 'N' + name.</summary>
    public bool TryGetNodeId(scoped ReadOnlySpan<byte> name, out ulong id)
    {
        id = 0;
        if (name.Length + 1 > MaxNameKeyLength)
            return false;
        Span<byte> key = stackalloc byte[MaxNameKeyLength];
        key[0] = NetnodeKey.NamePrefix;
        name.CopyTo(key[1..]);
        if (!Tree.TryGetValue(key[..(name.Length + 1)], out var value))
            return false;
        id = NetnodeKey.ReadLittleEndian(value);
        return true;
    }

    public bool TryGetNodeId(string name, out ulong id)
    {
        Span<byte> utf8 = stackalloc byte[MaxNameKeyLength];
        if (!Encoding.UTF8.TryGetBytes(name, utf8, out int length))
        {
            id = 0;
            return false;
        }
        return TryGetNodeId(utf8[..length], out id);
    }

    public bool TryGetNode(string name, out Netnode node)
    {
        bool found = TryGetNodeId(name, out ulong id);
        node = found ? new Netnode(this, id) : default;
        return found;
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
        if (!cursor.Seek(key[..length]))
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
