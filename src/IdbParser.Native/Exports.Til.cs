using System.Runtime.InteropServices;
using System.Text;
using IdbParser.Til;

namespace IdbParser.Native;

/// <summary>A standalone TIL file behind an idb_til handle.</summary>
internal sealed class NativeTil(TilFile til) : IDisposable
{
    private TilFile? til = til;

    public TilFile File => til ?? throw new InvalidOperationException("the TIL is closed");

    public void Dispose()
    {
        til?.Dispose();
        til = null;
    }
}

internal static unsafe partial class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "idb_til_open")]
    public static Status OpenTil(byte* path, byte* tilDirectory, nint* til)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(til);
            *til = 0;
            var file = TilFile.Open(Utf8.GetString(path));
            try
            {
                if (Utf8.GetStringOrNull(tilDirectory) is { } directory)
                    file.LoadBases([directory]);
                *til = Handles.Add(new NativeTil(file));
            }
            catch
            {
                file.Dispose();
                throw;
            }
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_til_close")]
    public static Status CloseTil(nint til)
    {
        try
        {
            Handles.Remove<NativeTil>(til).Dispose();
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_til_get_info")]
    public static Status GetTilInfo(nint til, TilInfoRecord* info)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(info);
            var file = Handles.Get<NativeTil>(til).File;
            *info = new TilInfoRecord
            {
                Format = file.Header.Format,
                Flags = (uint)file.Header.Flags,
                TypeCount = (uint)file.Types.Count,
                SymbolCount = (uint)file.Symbols.Count,
                MacroCount = (uint)file.Macros.Count,
                NextOrdinal = file.NextOrdinal,
                PointerSize = file.PointerSize,
            };
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_til_get_description")]
    public static Status GetTilDescription(nint til, byte** text)
    {
        try
        {
            return Utf8.Return(Handles.Get<NativeTil>(til).File.Header.Description, text);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_til_types")]
    public static Status OpenTilTypes(nint til, nint* cursor)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(cursor);
            var native = Handles.Get<NativeTil>(til);
            *cursor = Handles.Add(new TypeCursor(null, () => native.File));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_til_find_type")]
    public static Status FindTilType(nint til, byte* name, ulong* ordinal)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(ordinal);
            *ordinal = 0;
            var file = Handles.Get<NativeTil>(til).File;
            if (!file.TryFindType(Utf8.GetString(name), out var owner, out int index) || !ReferenceEquals(owner, file))
                return Status.NotFound;
            *ordinal = file.Types[index].Ordinal;
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_til_print_type")]
    public static Status PrintTilType(nint til, ulong ordinal, byte** declaration)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(declaration);
            *declaration = null;
            var file = Handles.Get<NativeTil>(til).File;
            int index = file.IndexOfOrdinal(ordinal);
            if (index < 0)
                return Status.NotFound;
            string name = Encoding.UTF8.GetString(file.Types[index].Name);
            return Utf8.Return(new TypePrinter(file).PrintDeclaration(name, file.GetType(index)), declaration);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }
}
