using System.Runtime.InteropServices;
using IdbParser.Netnodes;

namespace IdbParser.Native;

/// <summary>Walks the '$ segs' sup indexes one lookup at a time, so it holds no enumerator between calls.</summary>
internal sealed class SegmentCursor(NativeDatabase database) : Cursor(database, 2)
{
    private Netnode node;
    private bool started;
    private ulong last;

    public unsafe Status Next(SegmentRecord* output)
    {
        var file = File;
        if (!started)
        {
            started = true;
            if (!file.Netnodes.TryGetNode("$ segs", out node) || !node.TryGetFirstIndex(NetnodeTag.Sup, out last))
                return Finish();
        }
        else if (node.IsDefault || !node.TryGetNextIndex(NetnodeTag.Sup, last, out last))
        {
            return Finish();
        }
        while (true)
        {
            if (file.Segments.TryFind(last, out var segment) && segment.Start == last)
            {
                Records.Fill(file.Segments, segment, Memory, 0, 1, output);
                return Status.Ok;
            }
            if (!node.TryGetNextIndex(NetnodeTag.Sup, last, out last))
                return Finish();
        }
    }

    private Status Finish()
    {
        node = default;
        return Status.End;
    }
}

internal static unsafe partial class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "idb_segments")]
    public static Status OpenSegments(nint db, nint* cursor)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(cursor);
            *cursor = Handles.Add(new SegmentCursor(Handles.Get<NativeDatabase>(db)));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_segments_next")]
    public static Status NextSegment(nint cursor, SegmentRecord* segment)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(segment);
            return Handles.Get<SegmentCursor>(cursor).Next(segment);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_find_segment")]
    public static Status FindSegment(nint db, ulong ea, SegmentRecord* segment)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(segment);
            var database = Handles.Get<NativeDatabase>(db);
            var segments = database.File.Segments;
            if (!segments.TryFind(ea, out var found))
                return Status.NotFound;
            Records.Fill(segments, found, database.Lookup, NativeDatabase.SegmentNameSlot, NativeDatabase.SegmentClassSlot, segment);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_add_segment")]
    public static Status AddSegment(nint db, ulong start, ulong end, byte* name, byte* className, uint permissions, int bitness)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.Add(start, end, Utf8.GetString(name), Utf8.GetString(className), permissions, bitness < 0 ? null : (uint)bitness);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_delete_segment")]
    public static Status DeleteSegment(nint db, ulong start)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.Delete(start);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_segment_name")]
    public static Status SetSegmentName(nint db, ulong start, byte* name)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.SetName(start, Utf8.GetString(name));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_segment_class")]
    public static Status SetSegmentClass(nint db, ulong start, byte* className)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.SetClass(start, Utf8.GetString(className));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_segment_permissions")]
    public static Status SetSegmentPermissions(nint db, ulong start, uint permissions)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.SetPermissions(start, permissions);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_segment_alignment")]
    public static Status SetSegmentAlignment(nint db, ulong start, uint align)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.SetAlignment(start, align);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_segment_combination")]
    public static Status SetSegmentCombination(nint db, ulong start, uint combination)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.SetCombination(start, combination);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_segment_color")]
    public static Status SetSegmentColor(nint db, ulong start, uint color)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.SetColor(start, color);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_segment_bitness")]
    public static Status SetSegmentBitness(nint db, ulong start, uint bitness)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.SetBitness(start, bitness);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_segment_start")]
    public static Status SetSegmentStart(nint db, ulong start, ulong newStart)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.SetStart(start, newStart);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_segment_end")]
    public static Status SetSegmentEnd(nint db, ulong start, ulong end)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.SetEnd(start, end);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_segment_register")]
    public static Status SetSegmentRegister(nint db, ulong start, int register, ulong value)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Segments.SetDefaultRegister(start, register, value);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }
}
