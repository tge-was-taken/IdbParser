using System.Runtime.InteropServices;
using IdbParser.Database;
using IdbParser.Netnodes;

namespace IdbParser.Native;

/// <summary>Walks the '$ funcs' sup indexes one lookup at a time.</summary>
internal sealed class FunctionCursor(NativeDatabase database, bool includeTails) : Cursor(database, 1)
{
    private Netnode node;
    private bool started;
    private ulong last;

    public unsafe Status Next(FunctionRecord* output)
    {
        var file = File;
        bool found;
        if (!started)
        {
            started = true;
            found = file.Netnodes.TryGetNode("$ funcs", out node) && node.TryGetFirstIndex(NetnodeTag.Sup, out last);
        }
        else
        {
            found = !node.IsDefault && node.TryGetNextIndex(NetnodeTag.Sup, last, out last);
        }
        for (; found; found = node.TryGetNextIndex(NetnodeTag.Sup, last, out last))
        {
            if (!file.Functions.TryFindChunk(last, out var chunk) || chunk.Start != last || (chunk.IsTail && !includeTails))
                continue;
            Records.Fill(file.Names, chunk, Memory, 0, output);
            return Status.Ok;
        }
        node = default;
        return Status.End;
    }
}

internal static unsafe partial class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "idb_functions")]
    public static Status OpenFunctions(nint db, int includeTails, nint* cursor)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(cursor);
            *cursor = Handles.Add(new FunctionCursor(Handles.Get<NativeDatabase>(db), includeTails != 0));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_functions_next")]
    public static Status NextFunction(nint cursor, FunctionRecord* function)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(function);
            return Handles.Get<FunctionCursor>(cursor).Next(function);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_find_function")]
    public static Status FindFunction(nint db, ulong ea, FunctionRecord* function)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(function);
            var database = Handles.Get<NativeDatabase>(db);
            if (!database.File.Functions.TryFind(ea, out var found))
                return Status.NotFound;
            Records.Fill(database.File.Names, found, database.Lookup, NativeDatabase.FunctionNameSlot, function);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_find_function_chunk")]
    public static Status FindFunctionChunk(nint db, ulong ea, FunctionRecord* function)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(function);
            var database = Handles.Get<NativeDatabase>(db);
            if (!database.File.Functions.TryFindChunk(ea, out var found))
                return Status.NotFound;
            Records.Fill(database.File.Names, found, database.Lookup, NativeDatabase.FunctionNameSlot, function);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_function_tails")]
    public static Status GetFunctionTails(nint db, ulong start, FunctionRecord* tails, nuint capacity, nuint* count)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(count);
            if (tails is null && capacity != 0)
                throw new ArgumentNullException(nameof(tails));
            var functions = Handles.Get<NativeDatabase>(db).File.Functions;
            if (!functions.TryGetFunction(start, out _))
                return Status.NotFound;
            var list = functions.GetTails(start);
            *count = (nuint)list.Count;
            for (int i = 0; i < list.Count && (nuint)i < capacity; i++)
                Records.Fill(null, list[i], null, 0, tails + i);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_function_comment")]
    public static Status GetFunctionComment(nint db, ulong start, int repeatable, byte** text)
    {
        try
        {
            return Utf8.Return(Handles.Get<NativeDatabase>(db).File.Functions.GetComment(start, repeatable != 0), text);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_function_comment")]
    public static Status SetFunctionComment(nint db, ulong start, byte* text, int repeatable)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Functions.SetComment(start, Utf8.GetStringOrNull(text), repeatable != 0);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_create_function")]
    public static Status CreateFunction(nint db, ulong start, ulong end, ulong flags)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Functions.CreateFunction(start, end, (FunctionFlags)flags);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_delete_function")]
    public static Status DeleteFunction(nint db, ulong start)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Functions.DeleteFunction(start);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_function_end")]
    public static Status SetFunctionEnd(nint db, ulong start, ulong end)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Functions.SetEnd(start, end);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_function_flags")]
    public static Status SetFunctionFlags(nint db, ulong start, ulong flags)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Functions.SetFlags(start, (FunctionFlags)flags);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_append_function_tail")]
    public static Status AppendFunctionTail(nint db, ulong start, ulong tailStart, ulong tailEnd)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Functions.AppendTail(start, tailStart, tailEnd);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_remove_function_tail")]
    public static Status RemoveFunctionTail(nint db, ulong start, ulong tailStart)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Functions.RemoveTail(start, tailStart);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_tail_owner")]
    public static Status SetTailOwner(nint db, ulong tailStart, ulong owner)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Functions.SetTailOwner(tailStart, owner);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }
}
