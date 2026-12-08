using System.Text;
using IdbParser.Database;
using IdbParser.Id0;

namespace IdbParser.Netnodes;

/// <summary>
/// One netnode. Array indexes are words: pass negative indexes as their two's complement
/// (for example unchecked((ulong)-1)); they are truncated to the database word size.
/// </summary>
public readonly struct Netnode
{
    private const int MaxHashKeyLength = 512;

    private readonly NetnodeStore store;

    internal Netnode(NetnodeStore store, ulong id)
    {
        this.store = store;
        Id = id;
    }

    public ulong Id { get; }

    public bool IsDefault => store is null;

    internal int WordSize => store.WordSize;

    /// <summary>Netnode value (tag 'V').</summary>
    public bool TryGetValue(out ReadOnlySpan<byte> value) => TryGetTagRecord(NetnodeTag.Value, out value);

    /// <summary>Netnode name (tag 'N').</summary>
    public bool TryGetName(out ReadOnlySpan<byte> name) => TryGetTagRecord(NetnodeTag.Name, out name);

    /// <summary>Name as text. Resolves names over 511 bytes, which are stored as a blob reference.</summary>
    public string? GetName()
    {
        if (!TryGetName(out var name))
            return null;
        if (!NetnodeStore.IsLongNameReference(name, WordSize))
            return Encoding.UTF8.GetString(TrimNul(name));
        return Encoding.UTF8.GetString(TrimNul(store.GetLongName(name)));
    }

    /// <summary>Name bytes without a trailing NUL. Long names are copied out of their blob.</summary>
    public bool TryGetResolvedName(out ReadOnlySpan<byte> name)
    {
        if (!TryGetName(out name))
            return false;
        name = NetnodeStore.IsLongNameReference(name, WordSize) ? store.GetLongName(name) : name;
        name = TrimNul(name);
        return true;
    }

    public bool HasAnyRecord()
    {
        Span<byte> key = stackalloc byte[9];
        int length = NetnodeKey.WriteNode(key, Id, WordSize);
        var cursor = store.Tree.RentCursor();
        try
        {
            return cursor.Seek(key[..length]) && cursor.Key.StartsWith(key[..length]);
        }
        finally
        {
            store.Tree.ReturnCursor(cursor);
        }
    }

    /// <summary>Record at '.' + id + tag + index: the raw bytes of a supval or any other array element.</summary>
    public bool TryGetSupval(ulong index, out ReadOnlySpan<byte> value, NetnodeTag tag = NetnodeTag.Sup)
    {
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteIndex(key, Id, tag, index, WordSize);
        return store.Tree.TryGetValue(key[..length], out value);
    }

    /// <summary>Supval as text, without a trailing NUL.</summary>
    public string? GetSupString(ulong index, NetnodeTag tag = NetnodeTag.Sup) =>
        TryGetSupval(index, out var value, tag) ? Encoding.UTF8.GetString(TrimNul(value)) : null;

    /// <summary>Altval: little-endian word.</summary>
    public bool TryGetAltval(ulong index, out ulong value, NetnodeTag tag = NetnodeTag.Alt)
    {
        bool found = TryGetSupval(index, out var bytes, tag);
        value = found ? NetnodeKey.ReadLittleEndian(bytes) : 0;
        return found;
    }

    public ulong GetAltval(ulong index, NetnodeTag tag = NetnodeTag.Alt) =>
        TryGetAltval(index, out ulong value, tag) ? value : 0;

    /// <summary>Charval: the first byte of the element record.</summary>
    public bool TryGetCharval(ulong index, out byte value, NetnodeTag tag)
    {
        bool found = TryGetSupval(index, out var bytes, tag) && bytes.Length > 0;
        value = found ? bytes[0] : (byte)0;
        return found;
    }

    public bool TryGetHashval(scoped ReadOnlySpan<byte> hashKey, out ReadOnlySpan<byte> value, NetnodeTag tag = NetnodeTag.Hash)
    {
        value = default;
        if (hashKey.Length > MaxHashKeyLength)
            return false;
        Span<byte> key = stackalloc byte[2 + 8 + MaxHashKeyLength];
        int length = NetnodeKey.WriteHash(key, Id, tag, hashKey, WordSize);
        return store.Tree.TryGetValue(key[..length], out value);
    }

    public bool TryGetHashval(string hashKey, out ReadOnlySpan<byte> value, NetnodeTag tag = NetnodeTag.Hash)
    {
        Span<byte> utf8 = stackalloc byte[MaxHashKeyLength];
        if (!Encoding.UTF8.TryGetBytes(hashKey, utf8, out int length))
        {
            value = default;
            return false;
        }
        return TryGetHashval(utf8[..length], out value, tag);
    }

    /// <summary>Total size of the blob stored as consecutive elements start, start + 1, ...</summary>
    public long GetBlobSize(ulong start, NetnodeTag tag) => ReadBlob(start, tag, default, measureOnly: true);

    /// <summary>Copies the blob into <paramref name="destination"/>; returns the bytes written.</summary>
    public int CopyBlob(ulong start, NetnodeTag tag, Span<byte> destination) =>
        (int)ReadBlob(start, tag, destination, measureOnly: false);

    public byte[] GetBlob(ulong start, NetnodeTag tag)
    {
        long size = GetBlobSize(start, tag);
        if (size == 0)
            return [];
        var result = new byte[size];
        CopyBlob(start, tag, result);
        return result;
    }

    public bool TryGetFirstIndex(NetnodeTag tag, out ulong index) =>
        FindIndex(tag, 0, SeekMode.GreaterOrEqual, forward: true, out index);

    public bool TryGetNextIndex(NetnodeTag tag, ulong current, out ulong index) =>
        FindIndex(tag, current, SeekMode.Greater, forward: true, out index);

    public bool TryGetLastIndex(NetnodeTag tag, out ulong index) =>
        FindIndex(tag, ulong.MaxValue, SeekMode.LessOrEqual, forward: false, out index);

    public bool TryGetPrevIndex(NetnodeTag tag, ulong current, out ulong index) =>
        FindIndex(tag, current, SeekMode.Less, forward: false, out index);

    /// <summary>Records of one tag: array elements (index set) and hash entries (raw key bytes).</summary>
    public NetnodeEnumerator EnumerateTag(NetnodeTag tag)
    {
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteTag(key, Id, tag, WordSize);
        return new NetnodeEnumerator(store, key[..length]);
    }

    /// <summary>Every record of this node in key order.</summary>
    public NetnodeEnumerator EnumerateAll()
    {
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteNode(key, Id, WordSize);
        return new NetnodeEnumerator(store, key[..length]);
    }

    /// <summary>Sets the netnode value (tag 'V'). Edits go to the tree's overlay, created on first use.</summary>
    public void SetValue(ReadOnlySpan<byte> value) => SetTagRecord(NetnodeTag.Value, value);

    public void DeleteValue() => DeleteTagRecord(NetnodeTag.Value);

    public void SetSupval(ulong index, ReadOnlySpan<byte> value, NetnodeTag tag = NetnodeTag.Sup)
    {
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteIndex(key, Id, tag, index, WordSize);
        Overlay.Set(key[..length], value);
    }

    public void DeleteSupval(ulong index, NetnodeTag tag = NetnodeTag.Sup)
    {
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteIndex(key, Id, tag, index, WordSize);
        Overlay.Delete(key[..length]);
    }

    public void SetAltval(ulong index, ulong value, NetnodeTag tag = NetnodeTag.Alt)
    {
        Span<byte> bytes = stackalloc byte[8];
        int length = RecordWriter.WriteAltval(value, WordSize, bytes);
        SetSupval(index, bytes[..length], tag);
    }

    public void DeleteAltval(ulong index, NetnodeTag tag = NetnodeTag.Alt) => DeleteSupval(index, tag);

    public void SetHashval(scoped ReadOnlySpan<byte> hashKey, ReadOnlySpan<byte> value, NetnodeTag tag = NetnodeTag.Hash)
    {
        Span<byte> key = stackalloc byte[2 + 8 + Id0Overlay.MaxKeyLength];
        int length = NetnodeKey.WriteHash(key, Id, tag, hashKey, WordSize);
        Overlay.Set(key[..length], value);
    }

    public void DeleteHashval(scoped ReadOnlySpan<byte> hashKey, NetnodeTag tag = NetnodeTag.Hash)
    {
        Span<byte> key = stackalloc byte[2 + 8 + Id0Overlay.MaxKeyLength];
        int length = NetnodeKey.WriteHash(key, Id, tag, hashKey, WordSize);
        Overlay.Delete(key[..length]);
    }

    /// <summary>Replaces the blob at <paramref name="start"/> with <paramref name="data"/> in chunks of up to 1024 bytes.</summary>
    public void SetBlob(ulong start, NetnodeTag tag, ReadOnlySpan<byte> data)
    {
        DeleteBlob(start, tag);
        ulong index = start;
        for (int offset = 0; offset < data.Length; offset += Id0Overlay.MaxValueLength)
        {
            SetSupval(index, data.Slice(offset, Math.Min(Id0Overlay.MaxValueLength, data.Length - offset)), tag);
            index = (index + 1) & store.WordMask;
        }
    }

    /// <summary>Deletes the consecutive elements start, start + 1, ... that make up a blob.</summary>
    public void DeleteBlob(ulong start, NetnodeTag tag)
    {
        ulong index = start & store.WordMask;
        while (TryGetSupval(index, out _, tag))
        {
            DeleteSupval(index, tag);
            index = (index + 1) & store.WordMask;
        }
    }

    /// <summary>
    /// Sets the node name and its 'N' + name lookup key. Names over 511 bytes go to a long name
    /// blob (spec: ID0 netnode keys, long names). Throws if another node has the name.
    /// </summary>
    public void SetName(ReadOnlySpan<byte> name)
    {
        if (name.IsEmpty)
            throw new ArgumentException("name is empty", nameof(name));
        if (store.TryGetNodeId(name, out ulong owner))
        {
            if (owner == Id)
                return;
            throw new InvalidOperationException($"name is in use by node 0x{owner:X}");
        }
        DeleteName();
        int word = WordSize;
        Span<byte> nodeId = stackalloc byte[8];
        RecordWriter.WriteAltval(Id, word, nodeId);
        if (1 + name.Length <= Id0Overlay.MaxKeyLength)
        {
            SetTagRecord(NetnodeTag.Name, name);
            Span<byte> key = stackalloc byte[Id0Overlay.MaxKeyLength];
            key[0] = NetnodeKey.NamePrefix;
            name.CopyTo(key[1..]);
            Overlay.Set(key[..(1 + name.Length)], nodeId[..word]);
            return;
        }
        ulong nameId = store.GetNextLongNameId();
        Span<byte> reference = stackalloc byte[2 + 8];
        reference[0] = NetnodeKey.NamePrefix;
        reference[1] = 0;
        NetnodeKey.WriteWord(reference[2..], nameId, word);
        store.GetNode(store.GetOrCreateLongNameNodeId()).SetBlob(nameId * NetnodeStore.LongNameIndexStride, NetnodeTag.Sup, name);
        SetTagRecord(NetnodeTag.Name, reference[1..(2 + word)]);
        Overlay.Set(reference[..(2 + word)], nodeId[..word]);
    }

    public void SetName(string name)
    {
        byte[] utf8 = Encoding.UTF8.GetBytes(name);
        SetName(utf8);
    }

    /// <summary>Deletes the name, its lookup key and a long name blob.</summary>
    public void DeleteName()
    {
        if (!TryGetName(out var name))
            return;
        int word = WordSize;
        Span<byte> key = stackalloc byte[Id0Overlay.MaxKeyLength];
        key[0] = NetnodeKey.NamePrefix;
        int length;
        if (NetnodeStore.IsLongNameReference(name, word))
        {
            ulong nameId = NetnodeKey.ReadWord(name[1..], word);
            name.CopyTo(key[1..]);
            length = 1 + name.Length;
            store.GetNode(store.GetLongNameNodeId()).DeleteBlob(nameId * NetnodeStore.LongNameIndexStride, NetnodeTag.Sup);
        }
        else
        {
            var text = TrimNul(name);
            text.CopyTo(key[1..]);
            length = 1 + text.Length;
        }
        if (store.Tree.TryGetValue(key[..length], out var owner) && NetnodeKey.ReadLittleEndian(owner) == Id)
            Overlay.Delete(key[..length]);
        DeleteTagRecord(NetnodeTag.Name);
    }

    /// <summary>Deletes every record of the node and its name lookup key.</summary>
    public void Delete()
    {
        DeleteName();
        Span<byte> prefix = stackalloc byte[9];
        int prefixLength = NetnodeKey.WriteNode(prefix, Id, WordSize);
        Span<byte> key = stackalloc byte[BTree.MaxKeyLength];
        var cursor = store.Tree.RentCursor();
        try
        {
            bool valid = cursor.Seek(prefix[..prefixLength]);
            while (valid && cursor.Key.StartsWith(prefix[..prefixLength]))
            {
                var current = cursor.Key;
                current.CopyTo(key);
                Overlay.Delete(key[..current.Length]);
                valid = cursor.MoveNext();
            }
        }
        finally
        {
            store.Tree.ReturnCursor(cursor);
        }
    }

    public override string ToString() => $"node 0x{Id:X}";

    private Id0Overlay Overlay => store.Tree.GetOrCreateOverlay();

    private void SetTagRecord(NetnodeTag tag, ReadOnlySpan<byte> value)
    {
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteTag(key, Id, tag, WordSize);
        Overlay.Set(key[..length], value);
    }

    private void DeleteTagRecord(NetnodeTag tag)
    {
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteTag(key, Id, tag, WordSize);
        Overlay.Delete(key[..length]);
    }

    private bool TryGetTagRecord(NetnodeTag tag, out ReadOnlySpan<byte> value)
    {
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteTag(key, Id, tag, WordSize);
        return store.Tree.TryGetValue(key[..length], out value);
    }

    private bool FindIndex(NetnodeTag tag, ulong from, SeekMode mode, bool forward, out ulong index)
    {
        index = 0;
        int word = WordSize;
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteIndex(key, Id, tag, from, word);
        var prefix = key[..(length - word)];
        var cursor = store.Tree.RentCursor();
        try
        {
            bool valid = cursor.Seek(key[..length], mode);
            while (valid && cursor.Key.StartsWith(prefix))
            {
                var found = cursor.Key;
                if (found.Length == length)
                {
                    index = NetnodeKey.ReadWord(found[prefix.Length..], word);
                    return true;
                }
                valid = forward ? cursor.MoveNext() : cursor.MovePrev();
            }
            return false;
        }
        finally
        {
            store.Tree.ReturnCursor(cursor);
        }
    }

    private long ReadBlob(ulong start, NetnodeTag tag, Span<byte> destination, bool measureOnly)
    {
        int word = WordSize;
        ulong mask = store.WordMask;
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteIndex(key, Id, tag, start, word);
        var prefix = key[..(length - word)];
        var cursor = store.Tree.RentCursor();
        try
        {
            long total = 0;
            ulong expected = start & mask;
            bool valid = cursor.Seek(key[..length], SeekMode.Equal);
            while (valid)
            {
                var found = cursor.Key;
                if (found.Length != length || !found.StartsWith(prefix) || NetnodeKey.ReadWord(found[prefix.Length..], word) != expected)
                    break;
                var chunk = cursor.Value;
                if (!measureOnly)
                {
                    if (chunk.Length > destination.Length - total)
                        throw new ArgumentException("destination is smaller than the blob", nameof(destination));
                    chunk.CopyTo(destination[(int)total..]);
                }
                total += chunk.Length;
                expected = (expected + 1) & mask;
                valid = cursor.MoveNext();
            }
            return total;
        }
        finally
        {
            store.Tree.ReturnCursor(cursor);
        }
    }

    internal static ReadOnlySpan<byte> TrimNul(ReadOnlySpan<byte> bytes) =>
        bytes.Length > 0 && bytes[^1] == 0 ? bytes[..^1] : bytes;
}

public readonly ref struct NetnodeRecord(NetnodeTag tag, ReadOnlySpan<byte> subKey, ReadOnlySpan<byte> value, int wordSize)
{
    public NetnodeTag Tag { get; } = tag;

    /// <summary>Key bytes after the tag: a BE word index for arrays, the key string for hashvals, empty for 'V'/'N'.</summary>
    public ReadOnlySpan<byte> SubKey { get; } = subKey;

    public ReadOnlySpan<byte> Value { get; } = value;

    public bool HasIndex => SubKey.Length == wordSize;

    public ulong Index => HasIndex ? NetnodeKey.ReadWord(SubKey, wordSize) : 0;

    private readonly int wordSize = wordSize;
}

/// <summary>Records under one node or one node and tag. Dispose it (foreach does) to return its pooled cursor.</summary>
public ref struct NetnodeEnumerator
{
    private readonly int wordSize;
    private PrefixBuffer prefix;
    private readonly int prefixLength;
    private readonly BTree tree;
    private BTreeCursor? cursor;
    private bool started;

    internal NetnodeEnumerator(NetnodeStore store, scoped ReadOnlySpan<byte> keyPrefix)
    {
        tree = store.Tree;
        wordSize = store.WordSize;
        keyPrefix.CopyTo(prefix);
        prefixLength = keyPrefix.Length;
    }

    public readonly NetnodeEnumerator GetEnumerator() => this;

    public readonly NetnodeRecord Current
    {
        get
        {
            var key = cursor!.Key;
            return new NetnodeRecord((NetnodeTag)key[1 + wordSize], key[(2 + wordSize)..], cursor.Value, wordSize);
        }
    }

    public bool MoveNext()
    {
        ReadOnlySpan<byte> keyPrefix = ((ReadOnlySpan<byte>)prefix)[..prefixLength];
        bool valid;
        if (!started)
        {
            started = true;
            cursor = tree.RentCursor();
            valid = cursor.Seek(keyPrefix);
        }
        else
        {
            if (cursor is null)
                return false;
            valid = cursor.MoveNext();
        }
        while (valid)
        {
            var key = cursor.Key;
            if (!key.StartsWith(keyPrefix))
                break;
            if (key.Length >= 2 + wordSize)
                return true;
            valid = cursor.MoveNext();
        }
        Dispose();
        return false;
    }

    public void Dispose()
    {
        if (cursor is null)
            return;
        tree.ReturnCursor(cursor);
        cursor = null;
    }

    [System.Runtime.CompilerServices.InlineArray(NetnodeKey.MaxArrayKeyLength)]
    private struct PrefixBuffer
    {
        private byte element;
    }
}
