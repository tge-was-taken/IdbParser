using System.Runtime.InteropServices;
using System.Text;
using IdbParser.Til;

namespace IdbParser.Native;

/// <summary>Types of a TIL by bucket index, with their printed declaration and size.</summary>
internal sealed class TypeCursor(NativeDatabase? database, Func<TilFile?> getTil) : Cursor(database, 6)
{
    private int index;
    private TilFile? printerTil;
    private TypePrinter? printer;

    public unsafe Status Next(TypeRecord* output)
    {
        var til = getTil();
        if (til is null || index >= til.Types.Count)
            return Status.End;
        if (!ReferenceEquals(til, printerTil))
        {
            printerTil = til;
            printer = new TypePrinter(til);
        }
        int current = index++;
        var entry = til.Types[current];
        string name = entry.GetName();
        string? declaration = Types.TryPrint(til, printer!, name, current);
        *output = new TypeRecord
        {
            Ordinal = entry.Ordinal,
            Size = Types.TryGetSize(til, current),
            Flags = entry.Flags,
            Index = current,
            Name = Memory.Set(0, entry.Name),
            Declaration = Memory.Set(1, declaration),
            Comment = Memory.Set(2, entry.Comment),
            TypeString = Memory.Set(3, entry.TypeString),
            TypeStringLength = (nuint)entry.TypeString.Length,
            FieldNames = Memory.Set(4, entry.FieldNames),
            FieldNamesLength = (nuint)entry.FieldNames.Length,
            FieldComments = Memory.Set(5, entry.FieldComments),
            FieldCommentsLength = (nuint)entry.FieldComments.Length,
        };
        return Status.Ok;
    }
}

internal static class Types
{
    public static string? TryPrint(TilFile til, TypePrinter printer, string name, int index)
    {
        try
        {
            return printer.PrintDeclaration(name, til.GetType(index));
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }

    public static long TryGetSize(TilFile til, int index)
    {
        try
        {
            return TypeLayout.GetSize(til, index);
        }
        catch (InvalidDataException)
        {
            return -1;
        }
    }

    public static TilFile GetTil(IdbFile file) => file.LocalTypes ?? throw new NotSupportedException("the database has no TIL section");

    public static uint GetOrdinal(ulong ordinal) => ordinal is 0 or > uint.MaxValue ? throw new ArgumentOutOfRangeException(nameof(ordinal)) : (uint)ordinal;
}

internal static unsafe partial class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "idb_types")]
    public static Status OpenTypes(nint db, nint* cursor)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(cursor);
            var database = Handles.Get<NativeDatabase>(db);
            *cursor = Handles.Add(new TypeCursor(database, () => database.File.LocalTypes));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_types_next")]
    public static Status NextType(nint cursor, TypeRecord* type)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(type);
            return Handles.Get<TypeCursor>(cursor).Next(type);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_type_count")]
    public static Status GetTypeCount(nint db, uint* count)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(count);
            *count = (uint)(Handles.Get<NativeDatabase>(db).File.LocalTypes?.Types.Count ?? 0);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_find_type")]
    public static Status FindType(nint db, byte* name, ulong* ordinal)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(ordinal);
            var file = Handles.Get<NativeDatabase>(db).File;
            *ordinal = file.LocalTypes is null ? 0 : file.Types.GetOrdinal(Utf8.GetString(name));
            return *ordinal == 0 ? Status.NotFound : Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_print_type")]
    public static Status PrintType(nint db, ulong ordinal, byte** declaration)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(declaration);
            *declaration = null;
            var til = Types.GetTil(Handles.Get<NativeDatabase>(db).File);
            int index = til.IndexOfOrdinal(ordinal);
            if (index < 0)
                return Status.NotFound;
            string name = Encoding.UTF8.GetString(til.Types[index].Name);
            return Utf8.Return(new TypePrinter(til).PrintDeclaration(name, til.GetType(index)), declaration);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_add_type")]
    public static Status AddType(nint db, byte* name, byte* typeString, nuint typeStringLength, byte* fieldNames, nuint fieldNamesLength,
        byte* fieldComments, nuint fieldCommentsLength, byte* comment, ulong* ordinal)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(ordinal);
            var file = Handles.Get<NativeDatabase>(db).File;
            var type = Types.GetTil(file).Decode(Utf8.GetBytes(typeString, typeStringLength), Utf8.GetBytes(fieldNames, fieldNamesLength),
                Utf8.GetBytes(fieldComments, fieldCommentsLength));
            *ordinal = file.Types.Add(Utf8.GetString(name), type, Utf8.GetStringOrNull(comment));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_replace_type")]
    public static Status ReplaceType(nint db, ulong ordinal, byte* name, byte* typeString, nuint typeStringLength, byte* fieldNames,
        nuint fieldNamesLength, byte* fieldComments, nuint fieldCommentsLength, byte* comment)
    {
        try
        {
            var file = Handles.Get<NativeDatabase>(db).File;
            var type = Types.GetTil(file).Decode(Utf8.GetBytes(typeString, typeStringLength), Utf8.GetBytes(fieldNames, fieldNamesLength),
                Utf8.GetBytes(fieldComments, fieldCommentsLength));
            file.Types.Replace(Types.GetOrdinal(ordinal), Utf8.GetString(name), type, Utf8.GetStringOrNull(comment));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_rename_type")]
    public static Status RenameType(nint db, ulong ordinal, byte* name)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Types.Rename(Types.GetOrdinal(ordinal), Utf8.GetString(name));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_delete_type")]
    public static Status DeleteType(nint db, ulong ordinal)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Types.Delete(Types.GetOrdinal(ordinal));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_set_type_alias")]
    public static Status SetTypeAlias(nint db, ulong source, ulong target)
    {
        try
        {
            Handles.Get<NativeDatabase>(db).File.Types.SetAlias(Types.GetOrdinal(source), Types.GetOrdinal(target));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }
    [UnmanagedCallersOnly(EntryPoint = "idb_parse_decl")]
    public static Status ParseDeclaration(nint db, byte* text, byte** name, byte** typeString, nuint* typeStringLength, byte** fieldNames,
        nuint* fieldNamesLength, byte** fieldComments, nuint* fieldCommentsLength)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(text);
            ArgumentNullException.ThrowIfNull(name);
            ArgumentNullException.ThrowIfNull(typeString);
            ArgumentNullException.ThrowIfNull(typeStringLength);
            ArgumentNullException.ThrowIfNull(fieldNames);
            ArgumentNullException.ThrowIfNull(fieldNamesLength);
            ArgumentNullException.ThrowIfNull(fieldComments);
            ArgumentNullException.ThrowIfNull(fieldCommentsLength);
            *name = null;
            *typeString = null;
            *fieldNames = null;
            *fieldComments = null;
            var file = db == 0 ? null : Handles.Get<NativeDatabase>(db).File;
            var parser = new DeclarationParser(file?.LocalTypes, file?.Registers);
            var parsed = parser.ParseDeclaration(Utf8.GetString(text));
            var encoded = TypeEncoder.Encode(parsed.Type);
            *name = Utf8.Allocate(parsed.Name, out _);
            *typeString = Utf8.Allocate(encoded.TypeString);
            *typeStringLength = (nuint)encoded.TypeString.Length;
            *fieldNames = Utf8.Allocate(encoded.FieldNames);
            *fieldNamesLength = (nuint)encoded.FieldNames.Length;
            *fieldComments = Utf8.Allocate(encoded.FieldComments);
            *fieldCommentsLength = (nuint)encoded.FieldComments.Length;
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_types_add_decl")]
    public static Status AddDeclarations(nint db, byte* text, ulong** ordinals, nuint* count)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(text);
            ArgumentNullException.ThrowIfNull(ordinals);
            ArgumentNullException.ThrowIfNull(count);
            *ordinals = null;
            *count = 0;
            uint[] added = Handles.Get<NativeDatabase>(db).File.Types.AddDeclarations(Utf8.GetString(text));
            ulong[] wide = [.. added.Select(o => (ulong)o)];
            *ordinals = (ulong*)Utf8.Allocate(MemoryMarshal.AsBytes(wide.AsSpan()));
            *count = (nuint)wide.Length;
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }
}
