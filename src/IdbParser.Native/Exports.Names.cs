using System.Runtime.InteropServices;

namespace IdbParser.Native;

/// <summary>Named addresses of the NAM list, resuming after the last address on each call.</summary>
internal sealed class NameCursor(NativeDatabase database, ulong first) : Cursor(database, 1)
{
    private ulong next = first;
    private bool done;

    public unsafe Status Next(ulong* ea, byte** name)
    {
        var names = File.Names;
        if (done)
            return Status.End;
        var addresses = names.EnumerateAddresses(next);
        if (!addresses.MoveNext())
        {
            done = true;
            return Status.End;
        }
        ulong address = addresses.Current;
        done = address == ulong.MaxValue;
        next = address + 1;
        names.TryGetName(address, out var bytes);
        *ea = address;
        *name = Memory.Set(0, bytes);
        return Status.Ok;
    }
}

/// <summary>Comments and extra lines in address order; each call seeks back to the last address.</summary>
internal sealed class CommentCursor(NativeDatabase database, ulong first) : Cursor(database, 1)
{
    private ulong address = first;
    private int doneAtAddress;
    private bool done;

    public unsafe Status Next(CommentRecordNative* output)
    {
        if (done)
            return Status.End;
        using var comments = File.Comments.EnumerateFrom(address);
        int skip = doneAtAddress;
        while (comments.MoveNext())
        {
            var record = comments.Current;
            if (record.Address == address && skip > 0)
            {
                skip--;
                continue;
            }
            if (record.Address == address)
            {
                doneAtAddress++;
            }
            else
            {
                address = record.Address;
                doneAtAddress = 1;
            }
            *output = new CommentRecordNative
            {
                Address = record.Address,
                Kind = (int)record.Kind,
                Line = record.Line,
                Text = Memory.Set(0, record.GetText()),
            };
            return Status.Ok;
        }
        done = true;
        return Status.End;
    }
}

internal static unsafe partial class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "idb_names")]
    public static Status OpenNames(nint db, ulong first, nint* cursor)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(cursor);
            *cursor = Handles.Add(new NameCursor(Handles.Get<NativeDatabase>(db), first));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_names_next")]
    public static Status NextName(nint cursor, ulong* ea, byte** name)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(ea);
            ArgumentNullException.ThrowIfNull(name);
            return Handles.Get<NameCursor>(cursor).Next(ea, name);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_name_count")]
    public static Status GetNameCount(nint db, ulong* count)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(count);
            *count = (ulong)Handles.Get<NativeDatabase>(db).File.Names.Count;
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_name")]
    public static Status GetName(nint db, ulong ea, byte** name)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(name);
            bool found = Handles.Get<NativeDatabase>(db).File.Names.TryGetName(ea, out var bytes);
            *name = found ? Utf8.Allocate(bytes) : null;
            return found ? Status.Ok : Status.NotFound;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_address")]
    public static Status GetAddress(nint db, byte* name, ulong* ea)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(ea);
            *ea = 0;
            return Handles.Get<NativeDatabase>(db).File.Names.TryGetAddress(Utf8.GetString(name), out *ea) ? Status.Ok : Status.NotFound;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_name")]
    public static Status SetName(nint db, ulong ea, byte* name)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Names.SetName(ea, Utf8.GetSpan(name));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_delete_name")]
    public static Status DeleteName(nint db, ulong ea)
    {
        try
        {
            return Handles.Get<NativeDatabase>(db).File.Names.DeleteName(ea) ? Status.Ok : Status.NotFound;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_comments")]
    public static Status OpenComments(nint db, ulong first, nint* cursor)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(cursor);
            *cursor = Handles.Add(new CommentCursor(Handles.Get<NativeDatabase>(db), first));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_comments_next")]
    public static Status NextComment(nint cursor, CommentRecordNative* comment)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(comment);
            return Handles.Get<CommentCursor>(cursor).Next(comment);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_comment")]
    public static Status GetComment(nint db, ulong ea, int repeatable, byte** text)
    {
        try
        {
            return Utf8.Return(Handles.Get<NativeDatabase>(db).File.Comments.GetComment(ea, repeatable != 0), text);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_comment")]
    public static Status SetComment(nint db, ulong ea, byte* text, int repeatable)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Comments.SetComment(ea, Utf8.GetStringOrNull(text), repeatable != 0);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_extra_lines")]
    public static Status GetExtraLines(nint db, ulong ea, int posterior, byte** text)
    {
        try
        {
            string[] lines = Handles.Get<NativeDatabase>(db).File.Comments.GetExtraLines(ea, posterior != 0);
            return Utf8.Return(lines.Length == 0 ? null : string.Join('\n', lines), text);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_extra_lines")]
    public static Status SetExtraLines(nint db, ulong ea, int posterior, byte** lines, nuint count)
    {
        try
        {
            if (lines is null && count != 0)
                throw new ArgumentNullException(nameof(lines));
            var comments = Handles.Get<NativeDatabase>(db).File.Comments;
            var text = new string[checked((int)count)];
            for (int i = 0; i < text.Length; i++)
                text[i] = Utf8.GetString(lines[i]);
            comments.SetExtraLines(ea, posterior != 0, text);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_flags")]
    public static Status GetFlags(nint db, ulong ea, uint* flags)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(flags);
            *flags = 0;
            return Handles.Get<NativeDatabase>(db).File.Flags.TryGetFlags(ea, out *flags) ? Status.Ok : Status.NotFound;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_item")]
    public static Status GetItem(nint db, ulong ea, ulong* head, ulong* end)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(head);
            ArgumentNullException.ThrowIfNull(end);
            (*head, *end) = Handles.Get<NativeDatabase>(db).File.Items.GetItem(ea);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_undefine")]
    public static Status Undefine(nint db, ulong ea, ulong count)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Items.Undefine(ea, count);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_create_data")]
    public static Status CreateData(nint db, ulong ea, ulong size, uint dataType)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Items.CreateData(ea, size, (Database.DataType)dataType);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_operand_type")]
    public static Status SetOperandType(nint db, ulong ea, int operand, uint operandType)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Items.SetOperandType(ea, operand, (Database.OperandType)operandType);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }
}
