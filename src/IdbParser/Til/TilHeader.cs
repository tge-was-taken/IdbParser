using System.Buffers.Binary;
using System.Text;

namespace IdbParser.Til;

[Flags]
public enum TilFlags : uint
{
    None = 0,
    Zip = 0x001,
    Macros = 0x002,
    ExtendedSizes = 0x004,
    Universal = 0x008,
    Ordinals = 0x010,
    Aliases = 0x020,
    Modified = 0x040,
    Streams = 0x080,
    LongDoubleSize = 0x100,
}

public enum CompilerId : byte
{
    Unknown = 0,
    VisualCpp = 1,
    BorlandCpp = 2,
    Watcom = 3,
    Gnu = 6,
    VisualAge = 7,
    Delphi = 8,
}

/// <summary>TIL header (spec TIL "Header").</summary>
public sealed class TilHeader
{
    public uint Format { get; private init; }
    public TilFlags Flags { get; private init; }
    public string Description { get; private init; } = "";

    /// <summary>Base TIL names this one depends on.</summary>
    public string[] Dependencies { get; private init; } = [];
    public CompilerId Compiler { get; private init; }
    public bool CompilerGuessed { get; private init; }

    /// <summary>cm byte: bits 0-1 pointer size, 2-3 memory model, 4-7 default calling convention.</summary>
    public byte Cm { get; private init; }
    public int SizeInt { get; private init; }
    public int SizeBool { get; private init; }
    public int SizeEnum { get; private init; }

    /// <summary>Default alignment in bytes, or 0 for the compiler default.</summary>
    public int DefaultAlign { get; private init; }
    public int SizeShort { get; private init; } = 2;
    public int SizeLong { get; private init; } = 4;
    public int SizeLongLong { get; private init; } = 8;
    public int SizeLongDouble { get; private init; }

    /// <summary>Header size in bytes.</summary>
    public int Length { get; private init; }

    /// <summary>Copy of the stored header bytes.</summary>
    public byte[] RawBytes { get; private init; } = [];

    /// <summary>Stored description bytes (the u8 length counts them), bytes after a NUL included.</summary>
    public ReadOnlySpan<byte> DescriptionBytes => RawBytes.AsSpan(descriptionOffset + 1, RawBytes[descriptionOffset]);

    /// <summary>Stored dependency list bytes, as <see cref="DescriptionBytes"/>.</summary>
    public ReadOnlySpan<byte> DependencyBytes => RawBytes.AsSpan(dependencyOffset + 1, RawBytes[dependencyOffset]);

    /// <summary>Stored alignment code: 0 for the compiler default, else log2(alignment) + 1.</summary>
    public byte AlignCode { get; private init; }

    private int descriptionOffset;
    private int dependencyOffset;

    public CallingConvention DefaultCallingConvention => (CallingConvention)(Cm >> 4);

    /// <summary>Near pointer size from the cm byte, or 0 when unknown.</summary>
    public int PointerSize => GetPointerSize(Cm, SizeInt);

    /// <summary>Near pointer size for a cm byte (TIL header or idainfo) and int size, or 0 when unknown.</summary>
    public static int GetPointerSize(byte cm, int sizeInt) => (cm & 3) switch
    {
        1 => sizeInt <= 2 ? 1 : 8,
        2 => 2,
        3 => 4,
        _ => 0,
    };

    /// <summary>Far pointer size from the cm byte, or 0 when unknown.</summary>
    public int FarPointerSize => (Cm & 3) switch
    {
        1 => SizeInt <= 2 ? 2 : 8,
        2 => 4,
        3 => 6,
        _ => 0,
    };

    public static ReadOnlySpan<byte> Magic => "IDATIL"u8;

    public static TilHeader Read(ReadOnlySpan<byte> data)
    {
        if (data.Length < 12 || !data.StartsWith(Magic))
            throw new InvalidDataException("not a TIL: missing IDATIL magic");
        int pos = 6;
        uint format = ReadU32(data, ref pos);
        TilFlags flags;
        if (format <= 0xF)
            flags = (TilFlags)format;
        else if (format <= 0x12)
            flags = (TilFlags)ReadU32(data, ref pos);
        else
            throw new InvalidDataException($"unsupported TIL format 0x{format:X}");

        int descriptionOffset = pos;
        string description = ReadShortString(data, ref pos);
        int dependencyOffset = pos;
        string dependencies = ReadShortString(data, ref pos);
        byte compiler = data[pos++];
        byte cm = data[pos++];
        int sizeInt = data[pos++];
        int sizeBool = data[pos++];
        int sizeEnum = data[pos++];
        int align = data[pos++];
        int sizeShort = 2, sizeLong = 4, sizeLongLong = 8, sizeLongDouble = 0;
        if ((flags & TilFlags.ExtendedSizes) != 0)
        {
            sizeShort = data[pos++];
            sizeLong = data[pos++];
            sizeLongLong = data[pos++];
        }
        if ((flags & TilFlags.LongDoubleSize) != 0)
            sizeLongDouble = data[pos++];

        return new TilHeader
        {
            Format = format,
            Flags = flags,
            Description = description,
            Dependencies = dependencies.Length == 0 ? [] : dependencies.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            Compiler = (CompilerId)(compiler & 0x7F),
            CompilerGuessed = (compiler & 0x80) != 0,
            Cm = cm,
            SizeInt = sizeInt,
            SizeBool = sizeBool,
            SizeEnum = sizeEnum,
            DefaultAlign = align == 0 ? 0 : 1 << (align - 1),
            SizeShort = sizeShort,
            SizeLong = sizeLong,
            SizeLongLong = sizeLongLong,
            SizeLongDouble = sizeLongDouble,
            Length = pos,
            RawBytes = data[..pos].ToArray(),
            AlignCode = (byte)align,
            descriptionOffset = descriptionOffset,
            dependencyOffset = dependencyOffset,
        };
    }

    internal static uint ReadU32(ReadOnlySpan<byte> data, ref int pos)
    {
        uint value = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos, 4));
        pos += 4;
        return value;
    }

    // u8 length, then bytes; some files count a trailing NUL in the length.
    private static string ReadShortString(ReadOnlySpan<byte> data, ref int pos)
    {
        int length = data[pos++];
        var bytes = data.Slice(pos, length);
        pos += length;
        int nul = bytes.IndexOf((byte)0);
        if (nul >= 0)
            bytes = bytes[..nul];
        return Encoding.UTF8.GetString(bytes);
    }
}
