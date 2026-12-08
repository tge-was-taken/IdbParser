using System.Buffers;
using System.Buffers.Binary;

namespace IdbParser.Til;

/// <summary>Encodes TIL bucket entries and macros as <see cref="TilBucket"/> reads them (spec: TIL, Body).</summary>
public static class TilEntryWriter
{
    private const int StringCount = 5;

    public static int GetEntryLength(in TilEntry entry, bool wideOrdinals) =>
        entry.IsOpaque ? entry.Raw.Length : GetEntryLength(entry.Flags, entry.Name, entry.TypeString, entry.Comment, entry.FieldNames, entry.FieldComments, wideOrdinals);

    public static int GetEntryLength(uint flags, ReadOnlySpan<byte> name, ReadOnlySpan<byte> type, ReadOnlySpan<byte> comment,
        ReadOnlySpan<byte> fieldNames, ReadOnlySpan<byte> fieldComments, bool wideOrdinals) =>
        4 + GetOrdinalLength(flags, wideOrdinals) + StringCount + name.Length + type.Length + comment.Length + fieldNames.Length + fieldComments.Length + 1;

    /// <summary>Writes an entry from its fields; an opaque entry is written as stored.</summary>
    public static int WriteEntry(in TilEntry entry, bool wideOrdinals, Span<byte> destination)
    {
        if (entry.IsOpaque)
        {
            entry.Raw.CopyTo(destination);
            return entry.Raw.Length;
        }
        return WriteEntry(entry.Flags, entry.Name, entry.Ordinal, entry.TypeString, entry.Comment, entry.FieldNames, entry.FieldComments,
            entry.StorageClass, wideOrdinals, destination);
    }

    /// <summary>Flags 0x7FFFFFFF (u32 ordinal) or 0xFFFFFFFF (u64 ordinal when <paramref name="wideOrdinals"/>).</summary>
    public static int WriteEntry(uint flags, ReadOnlySpan<byte> name, ulong ordinal, ReadOnlySpan<byte> type, ReadOnlySpan<byte> comment,
        ReadOnlySpan<byte> fieldNames, ReadOnlySpan<byte> fieldComments, StorageClass storageClass, bool wideOrdinals, Span<byte> destination)
    {
        int length = GetEntryLength(flags, name, type, comment, fieldNames, fieldComments, wideOrdinals);
        var d = destination[..length];
        BinaryPrimitives.WriteUInt32LittleEndian(d, flags);
        int pos = 4;
        WriteCString(d, ref pos, name);
        if (GetOrdinalLength(flags, wideOrdinals) == 8)
            BinaryPrimitives.WriteUInt64LittleEndian(d[pos..], ordinal);
        else
            BinaryPrimitives.WriteUInt32LittleEndian(d[pos..], checked((uint)ordinal));
        pos += GetOrdinalLength(flags, wideOrdinals);
        WriteCString(d, ref pos, type);
        WriteCString(d, ref pos, comment);
        WriteCString(d, ref pos, fieldNames);
        WriteCString(d, ref pos, fieldComments);
        d[pos] = (byte)storageClass;
        return length;
    }

    public static void WriteEntry(in TilEntry entry, bool wideOrdinals, IBufferWriter<byte> output) =>
        output.Advance(WriteEntry(entry, wideOrdinals, output.GetSpan(GetEntryLength(entry, wideOrdinals))));

    public static int GetMacroLength(in TilMacro macro) => macro.Name.Length + 1 + 2 + macro.Value.Length + 1;

    /// <summary>Macro: name, NUL, u16 flags, value, NUL.</summary>
    public static int WriteMacro(in TilMacro macro, Span<byte> destination)
    {
        var d = destination[..GetMacroLength(macro)];
        int pos = 0;
        WriteCString(d, ref pos, macro.Name);
        BinaryPrimitives.WriteUInt16LittleEndian(d[pos..], macro.Flags);
        pos += 2;
        WriteCString(d, ref pos, macro.Value);
        return pos;
    }

    public static void WriteMacro(in TilMacro macro, IBufferWriter<byte> output) =>
        output.Advance(WriteMacro(macro, output.GetSpan(GetMacroLength(macro))));

    private static int GetOrdinalLength(uint flags, bool wideOrdinals) => wideOrdinals && (flags & 0x80000000) != 0 ? 8 : 4;

    private static void WriteCString(Span<byte> d, ref int pos, ReadOnlySpan<byte> text)
    {
        text.CopyTo(d[pos..]);
        pos += text.Length;
        d[pos++] = 0;
    }
}
