using System.Runtime.InteropServices;
using IdbParser.Database;

namespace IdbParser.Native;

internal sealed class EntryPointCursor : Cursor
{
    private readonly List<(ulong Ordinal, ulong Address, byte[] Name, byte[]? Forwarder)> entries = [];
    private int index;

    public EntryPointCursor(NativeDatabase database) : base(database, 2)
    {
        foreach (var entry in database.File.EntryPoints)
            entries.Add((entry.Ordinal, entry.Address, entry.Name.ToArray(), entry.Forwarder.IsEmpty ? null : entry.Forwarder.ToArray()));
    }

    public unsafe Status Next(EntryPointRecord* output)
    {
        if (index >= entries.Count)
            return Status.End;
        var entry = entries[index++];
        *output = new EntryPointRecord
        {
            Ordinal = entry.Ordinal,
            Address = entry.Address,
            Name = Memory.Set(0, entry.Name),
            Forwarder = entry.Forwarder is null ? null : Memory.Set(1, entry.Forwarder),
        };
        return Status.Ok;
    }
}

internal sealed class ImportCursor : Cursor
{
    private readonly List<(int Module, ulong Address, ulong Ordinal, byte[] ModuleName, byte[] Name)> items = [];
    private int index;

    public ImportCursor(NativeDatabase database) : base(database, 2)
    {
        var imports = database.File.Imports;
        foreach (var module in imports)
        {
            byte[] moduleName = module.Name.ToArray();
            foreach (var item in imports.EnumerateItems(module.Node))
                items.Add((module.Index, item.Address, item.Ordinal, moduleName, item.Name.ToArray()));
        }
    }

    public unsafe Status Next(ImportRecord* output)
    {
        if (index >= items.Count)
            return Status.End;
        var item = items[index++];
        *output = new ImportRecord
        {
            Address = item.Address,
            Ordinal = item.Ordinal,
            ModuleIndex = item.Module,
            Module = Memory.Set(0, item.ModuleName),
            Name = item.Name.Length == 0 ? null : Memory.Set(1, item.Name),
        };
        return Status.Ok;
    }
}

internal static unsafe partial class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "idb_entry_points")]
    public static Status OpenEntryPoints(nint db, nint* cursor)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(cursor);
            *cursor = Handles.Add(new EntryPointCursor(Handles.Get<NativeDatabase>(db)));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_entry_points_next")]
    public static Status NextEntryPoint(nint cursor, EntryPointRecord* entry)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(entry);
            return Handles.Get<EntryPointCursor>(cursor).Next(entry);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_imports")]
    public static Status OpenImports(nint db, nint* cursor)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(cursor);
            *cursor = Handles.Add(new ImportCursor(Handles.Get<NativeDatabase>(db)));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_imports_next")]
    public static Status NextImport(nint cursor, ImportRecord* item)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(item);
            return Handles.Get<ImportCursor>(cursor).Next(item);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }
}
