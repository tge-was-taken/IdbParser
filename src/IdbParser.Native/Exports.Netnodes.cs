using System.Runtime.InteropServices;
using IdbParser.Id0;
using IdbParser.Netnodes;

namespace IdbParser.Native;

/// <summary>Records of one netnode (one tag, or all) read with a B-tree cursor over the key prefix.</summary>
internal sealed class NetnodeRecordCursor(NativeDatabase database, ulong node, byte tag) : Cursor(database, 2)
{
    private readonly byte[] prefix = GetPrefix(database.File, node, tag);
    private BTreeCursor? cursor;
    private bool done;

    private static byte[] GetPrefix(IdbFile file, ulong node, byte tag)
    {
        int word = file.Header.WordSize;
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = tag == 0 ? NetnodeKey.WriteNode(key, node, word) : NetnodeKey.WriteTag(key, node, (NetnodeTag)tag, word);
        return key[..length].ToArray();
    }

    public unsafe Status Next(NetnodeRecordNative* output)
    {
        var file = File;
        if (done)
            return Status.End;
        bool valid;
        if (cursor is null)
        {
            cursor = file.Id0.CreateCursor();
            valid = cursor.Seek(prefix);
        }
        else
        {
            valid = cursor.MoveNext();
        }
        int word = file.Header.WordSize;
        if (!valid || !cursor.Key.StartsWith(prefix) || !NetnodeKey.TryParse(cursor.Key, word, out _, out var tag, out var rest))
        {
            done = true;
            cursor = null;
            return Status.End;
        }
        var value = cursor.Value;
        *output = new NetnodeRecordNative
        {
            Tag = (byte)tag,
            HasIndex = rest.Length == word ? (byte)1 : (byte)0,
            Index = rest.Length == word ? NetnodeKey.ReadWord(rest, word) : 0,
            SubKey = Memory.Set(0, rest),
            SubKeyLength = (nuint)rest.Length,
            Value = Memory.Set(1, value),
            ValueLength = (nuint)value.Length,
        };
        return Status.Ok;
    }
}

/// <summary>State behind an idb_btree_cursor.</summary>
internal sealed class NativeBTreeCursor(NativeDatabase database)
{
    private readonly BTreeCursor cursor = database.File.Id0.CreateCursor();

    public Scratch Memory { get; } = new(2);

    /// <summary>The cursor, once the database is known to be open.</summary>
    public BTreeCursor Cursor
    {
        get
        {
            _ = database.File;
            return cursor;
        }
    }
}

internal static unsafe partial class Exports
{
    private static Netnode GetNode(nint db, ulong node) => Handles.Get<NativeDatabase>(db).File.Netnodes.GetNode(node);

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_find")]
    public static Status FindNetnode(nint db, byte* name, ulong* node)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(node);
            *node = 0;
            return Handles.Get<NativeDatabase>(db).File.Netnodes.TryGetNodeId(Utf8.GetSpan(name), out *node) ? Status.Ok : Status.NotFound;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_create")]
    public static Status CreateNetnode(nint db, byte* name, ulong* node)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(node);
            var store = Handles.Get<NativeDatabase>(db).File.Netnodes;
            *node = (name is null ? store.CreateNode() : store.CreateNode(Utf8.GetString(name))).Id;
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_delete")]
    public static Status DeleteNetnode(nint db, ulong node)
    {
        try
        {
            GetNode(db, node).Delete();
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_get_name")]
    public static Status GetNetnodeName(nint db, ulong node, byte** name)
    {
        try
        {
            return Utf8.Return(GetNode(db, node).GetName(), name);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_set_name")]
    public static Status SetNetnodeName(nint db, ulong node, byte* name)
    {
        try
        {
            var netnode = GetNode(db, node);
            if (name is null)
                netnode.DeleteName();
            else
                netnode.SetName(Utf8.GetSpan(name));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_get_value")]
    public static Status GetNetnodeValue(nint db, ulong node, byte** value, nuint* length)
    {
        try
        {
            bool found = GetNode(db, node).TryGetValue(out var data);
            return Utf8.Return(data, found, value, length);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_set_value")]
    public static Status SetNetnodeValue(nint db, ulong node, byte* value, nuint length)
    {
        try
        {
            GetNode(db, node).SetValue(Utf8.GetBytes(value, length));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_delete_value")]
    public static Status DeleteNetnodeValue(nint db, ulong node)
    {
        try
        {
            GetNode(db, node).DeleteValue();
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_get_altval")]
    public static Status GetAltval(nint db, ulong node, byte tag, ulong index, ulong* value)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(value);
            *value = 0;
            return GetNode(db, node).TryGetAltval(index, out *value, (NetnodeTag)tag) ? Status.Ok : Status.NotFound;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_set_altval")]
    public static Status SetAltval(nint db, ulong node, byte tag, ulong index, ulong value)
    {
        try
        {
            GetNode(db, node).SetAltval(index, value, (NetnodeTag)tag);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_get_supval")]
    public static Status GetSupval(nint db, ulong node, byte tag, ulong index, byte** value, nuint* length)
    {
        try
        {
            bool found = GetNode(db, node).TryGetSupval(index, out var data, (NetnodeTag)tag);
            return Utf8.Return(data, found, value, length);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_set_supval")]
    public static Status SetSupval(nint db, ulong node, byte tag, ulong index, byte* value, nuint length)
    {
        try
        {
            GetNode(db, node).SetSupval(index, Utf8.GetBytes(value, length), (NetnodeTag)tag);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_delete_supval")]
    public static Status DeleteSupval(nint db, ulong node, byte tag, ulong index)
    {
        try
        {
            GetNode(db, node).DeleteSupval(index, (NetnodeTag)tag);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_get_hashval")]
    public static Status GetHashval(nint db, ulong node, byte tag, byte* key, nuint keyLength, byte** value, nuint* length)
    {
        try
        {
            bool found = GetNode(db, node).TryGetHashval(Utf8.GetBytes(key, keyLength), out var data, (NetnodeTag)tag);
            return Utf8.Return(data, found, value, length);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_set_hashval")]
    public static Status SetHashval(nint db, ulong node, byte tag, byte* key, nuint keyLength, byte* value, nuint length)
    {
        try
        {
            GetNode(db, node).SetHashval(Utf8.GetBytes(key, keyLength), Utf8.GetBytes(value, length), (NetnodeTag)tag);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_delete_hashval")]
    public static Status DeleteHashval(nint db, ulong node, byte tag, byte* key, nuint keyLength)
    {
        try
        {
            GetNode(db, node).DeleteHashval(Utf8.GetBytes(key, keyLength), (NetnodeTag)tag);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_get_blob")]
    public static Status GetBlob(nint db, ulong node, byte tag, ulong start, byte** value, nuint* length)
    {
        try
        {
            byte[] data = GetNode(db, node).GetBlob(start, (NetnodeTag)tag);
            return Utf8.Return(data, data.Length > 0, value, length);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_set_blob")]
    public static Status SetBlob(nint db, ulong node, byte tag, ulong start, byte* value, nuint length)
    {
        try
        {
            GetNode(db, node).SetBlob(start, (NetnodeTag)tag, Utf8.GetBytes(value, length));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_delete_blob")]
    public static Status DeleteBlob(nint db, ulong node, byte tag, ulong start)
    {
        try
        {
            GetNode(db, node).DeleteBlob(start, (NetnodeTag)tag);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_records")]
    public static Status OpenNetnodeRecords(nint db, ulong node, byte tag, nint* cursor)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(cursor);
            var database = Handles.Get<NativeDatabase>(db);
            *cursor = Handles.Add(new NetnodeRecordCursor(database, node & database.File.Netnodes.WordMask, tag));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_netnode_records_next")]
    public static Status NextNetnodeRecord(nint cursor, NetnodeRecordNative* record)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(record);
            return Handles.Get<NetnodeRecordCursor>(cursor).Next(record);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_btree_record_count")]
    public static Status GetRecordCount(nint db, ulong* count)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(count);
            *count = Handles.Get<NativeDatabase>(db).File.Id0.RecordCount;
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_btree_get")]
    public static Status GetRecord(nint db, byte* key, nuint keyLength, byte** value, nuint* length)
    {
        try
        {
            bool found = Handles.Get<NativeDatabase>(db).File.Id0.TryGetValue(Utf8.GetBytes(key, keyLength), out var data);
            return Utf8.Return(data, found, value, length);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_btree_cursor_open")]
    public static Status OpenBTreeCursor(nint db, nint* cursor)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(cursor);
            *cursor = Handles.Add(new NativeBTreeCursor(Handles.Get<NativeDatabase>(db)));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_btree_cursor_free")]
    public static Status FreeBTreeCursor(nint cursor)
    {
        try
        {
            Handles.Remove<NativeBTreeCursor>(cursor).Memory.Dispose();
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_btree_first")]
    public static Status MoveFirst(nint cursor)
    {
        try
        {
            return Handles.Get<NativeBTreeCursor>(cursor).Cursor.MoveFirst() ? Status.Ok : Status.End;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_btree_last")]
    public static Status MoveLast(nint cursor)
    {
        try
        {
            return Handles.Get<NativeBTreeCursor>(cursor).Cursor.MoveLast() ? Status.Ok : Status.End;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_btree_next")]
    public static Status MoveNext(nint cursor)
    {
        try
        {
            var btree = Handles.Get<NativeBTreeCursor>(cursor).Cursor;
            return btree.IsValid && btree.MoveNext() ? Status.Ok : Status.End;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_btree_prev")]
    public static Status MovePrev(nint cursor)
    {
        try
        {
            var btree = Handles.Get<NativeBTreeCursor>(cursor).Cursor;
            return btree.IsValid && btree.MovePrev() ? Status.Ok : Status.End;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_btree_seek")]
    public static Status Seek(nint cursor, byte* key, nuint keyLength, int mode)
    {
        try
        {
            if ((uint)mode > (uint)SeekMode.Less)
                throw new ArgumentOutOfRangeException(nameof(mode));
            var btree = Handles.Get<NativeBTreeCursor>(cursor).Cursor;
            return btree.Seek(Utf8.GetBytes(key, keyLength), (SeekMode)mode) ? Status.Ok : Status.NotFound;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_btree_record")]
    public static Status GetCursorRecord(nint cursor, byte** key, nuint* keyLength, byte** value, nuint* valueLength)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(key);
            ArgumentNullException.ThrowIfNull(keyLength);
            ArgumentNullException.ThrowIfNull(value);
            ArgumentNullException.ThrowIfNull(valueLength);
            var native = Handles.Get<NativeBTreeCursor>(cursor);
            var btree = native.Cursor;
            if (!btree.IsValid)
                throw new InvalidOperationException("the cursor has no current record");
            var keyBytes = btree.Key;
            var valueBytes = btree.Value;
            *key = native.Memory.Set(0, keyBytes);
            *keyLength = (nuint)keyBytes.Length;
            *value = native.Memory.Set(1, valueBytes);
            *valueLength = (nuint)valueBytes.Length;
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }
}
