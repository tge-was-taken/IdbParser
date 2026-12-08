using IdbParser.Til;

namespace IdbParser.Database;

/// <summary>
/// Packed idainfo record (Root Node S 0x41B994, IDA 7.0 and later), every field in stored order
/// (spec: Root Node, packed idainfo). Names follow SDK ida.hpp.
/// </summary>
public sealed class IdaInfo
{
    // '$ upgrade 700' A 0 bit: no length-prefixed field after the max autoname length.
    internal const ulong NoNameFieldBit = 0x10000;

    private const int CallingConventionVersion = 920;
    private const int MaxStringPrefixLength = 16;

    public ushort Version { get; private set; }
    public byte[] ProcessorName { get; private set; } = [];
    public ushort GenFlags { get; private set; }
    public uint Lflags { get; private set; }
    public uint DatabaseChangeCount { get; private set; }
    public ushort FileType { get; private set; }
    public ushort OsType { get; private set; }
    public ushort AppType { get; private set; }
    public ushort AsmType { get; private set; }
    public byte SpecialSegmentSize { get; private set; }
    public uint Af { get; private set; }
    public uint Af2 { get; private set; }
    public ulong BaseAddress { get; private set; }
    public ulong StartSs { get; private set; }
    public ulong StartCs { get; private set; }
    public ulong StartIp { get; private set; }
    public ulong StartEa { get; private set; }
    public ulong StartSp { get; private set; }
    public ulong Main { get; private set; }
    public ulong MinEa { get; private set; }
    public ulong MaxEa { get; private set; }
    public ulong OriginalMinEa { get; private set; }
    public ulong OriginalMaxEa { get; private set; }
    public ulong LowOffset { get; private set; }
    public ulong HighOffset { get; private set; }
    public ulong MaxRef { get; private set; }
    public ulong PrivateRangeStart { get; private set; }
    public ulong PrivateRangeSize { get; private set; }
    public ulong NetDelta { get; private set; }
    public byte XrefNum { get; private set; }
    public byte TypeXrefNum { get; private set; }
    public byte RefCommentNum { get; private set; }
    public byte XrefFlags { get; private set; }
    public ushort MaxAutoNameLength { get; private set; }

    /// <summary>Length-prefixed bytes and one byte after them; null when '$ upgrade 700' bit 0x10000 is set.</summary>
    public byte[]? NameField { get; private set; }

    public byte NameFieldTrailer { get; private set; }
    public byte NameType { get; private set; }
    public uint ShortDemangledNames { get; private set; }
    public uint LongDemangledNames { get; private set; }
    public byte DemangledNames { get; private set; }
    public byte ListNames { get; private set; }
    public byte Indent { get; private set; }
    public byte CommentIndent { get; private set; }
    public ushort Margin { get; private set; }
    public ushort XrefMargin { get; private set; }
    public uint OutputFlags { get; private set; }
    public byte CommentFlags { get; private set; }
    public byte Limiter { get; private set; }
    public ushort BinaryPrefixSize { get; private set; }
    public byte PrefixFlags { get; private set; }
    public byte StringLiteralFlags { get; private set; }
    public byte StringLiteralBreak { get; private set; }
    public byte StringLiteralZeroes { get; private set; }
    public uint StringType { get; private set; }
    public byte[] StringLiteralPrefix { get; private set; } = [];
    public ulong StringLiteralSerial { get; private set; }
    public ulong DataTypes { get; private set; }

    /// <summary>The 10 compiler bytes (id, cm, sizes); null when the record ends before them.</summary>
    public CompilerInfo? Compiler { get; private set; }

    /// <summary>dd after the compiler bytes, stored from idainfo version 920.</summary>
    public uint? CallingConvention { get; private set; }

    public uint? AbiBits { get; private set; }
    public uint? AppcallOptions { get; private set; }

    /// <summary>Bytes of the record consumed by the decoder, counted from "IDA".</summary>
    public int DecodedLength { get; private set; }

    public int Length { get; private set; }

    /// <summary>Parses a record that starts with "IDA"; throws InvalidDataException when the fields up to netdelta are cut short.</summary>
    /// <summary>Widens MinEa and MaxEa to cover [start, end); they never shrink.</summary>
    internal void IncludeRange(ulong start, ulong end)
    {
        MinEa = Math.Min(MinEa, start);
        MaxEa = Math.Max(MaxEa, end);
    }

    internal static IdaInfo Parse(ReadOnlySpan<byte> record, int word, ulong upgradeFlags)
    {
        const int headerLength = 5;
        if (record.Length < headerLength || !record[..3].SequenceEqual("IDA"u8))
            throw new InvalidDataException("idainfo record does not start with IDA");
        var info = new IdaInfo { Version = (ushort)(record[3] | record[4] << 8), Length = record.Length };
        var r = new PackedReader(record[headerLength..]);
        uint nameLength = r.ReadDd();
        if (nameLength > r.Remaining)
            throw new InvalidDataException("bad processor name length");
        info.ProcessorName = r.ReadBytes((int)nameLength).ToArray();
        info.GenFlags = r.ReadDw();
        info.Lflags = r.ReadDd();
        info.DatabaseChangeCount = r.ReadDd();
        info.FileType = r.ReadDw();
        info.OsType = r.ReadDw();
        info.AppType = r.ReadDw();
        info.AsmType = r.ReadDw();
        info.SpecialSegmentSize = r.ReadByte();
        info.Af = r.ReadDd();
        info.Af2 = r.ReadDd();
        info.BaseAddress = r.ReadEa(word);
        info.StartSs = r.ReadEa(word);
        info.StartCs = r.ReadEa(word);
        info.StartIp = r.ReadEa(word);
        info.StartEa = r.ReadEa(word);
        info.StartSp = r.ReadEa(word);
        info.Main = r.ReadEa(word);
        info.MinEa = r.ReadEa(word);
        info.MaxEa = r.ReadEa(word);
        info.OriginalMinEa = r.ReadEa(word);
        info.OriginalMaxEa = r.ReadEa(word);
        info.LowOffset = r.ReadEa(word);
        info.HighOffset = r.ReadEa(word);
        info.MaxRef = r.ReadEa(word);
        info.PrivateRangeStart = r.ReadEa(word);
        info.PrivateRangeSize = r.ReadEa(word);
        info.NetDelta = r.ReadEa(word);
        info.DecodedLength = headerLength + r.Position;
        try
        {
            info.ReadDisplayFields(ref r, word, upgradeFlags);
            info.DecodedLength = headerLength + r.Position;
        }
        catch (InvalidDataException)
        {
            // A record cut short after netdelta keeps the fields decoded up to netdelta.
        }
        return info;
    }

    private void ReadDisplayFields(ref PackedReader r, int word, ulong upgradeFlags)
    {
        XrefNum = r.ReadByte();
        TypeXrefNum = r.ReadByte();
        RefCommentNum = r.ReadByte();
        XrefFlags = r.ReadByte();
        MaxAutoNameLength = r.ReadDw();
        if ((upgradeFlags & NoNameFieldBit) == 0)
        {
            uint length = r.ReadDd();
            if (length > r.Remaining)
                throw new InvalidDataException("bad idainfo name field length");
            NameField = r.ReadBytes((int)length).ToArray();
            NameFieldTrailer = r.ReadByte();
        }
        NameType = r.ReadByte();
        ShortDemangledNames = r.ReadDd();
        LongDemangledNames = r.ReadDd();
        DemangledNames = r.ReadByte();
        ListNames = r.ReadByte();
        Indent = r.ReadByte();
        CommentIndent = r.ReadByte();
        Margin = r.ReadDw();
        XrefMargin = r.ReadDw();
        OutputFlags = r.ReadDd();
        CommentFlags = r.ReadByte();
        Limiter = r.ReadByte();
        BinaryPrefixSize = r.ReadDw();
        PrefixFlags = r.ReadByte();
        StringLiteralFlags = r.ReadByte();
        StringLiteralBreak = r.ReadByte();
        StringLiteralZeroes = r.ReadByte();
        StringType = r.ReadDd();
        uint prefixLength = r.ReadDd();
        if (prefixLength > MaxStringPrefixLength)
            throw new InvalidDataException("bad string literal prefix length");
        StringLiteralPrefix = r.ReadBytes((int)prefixLength).ToArray();
        StringLiteralSerial = r.ReadEa(word);
        DataTypes = r.ReadEa(word);
        var cc = r.ReadBytes(10);
        Compiler = new CompilerInfo((CompilerId)(cc[0] & 0x7F), (cc[0] & 0x80) != 0, cc[1], cc[2], cc[3], cc[4], cc[5], cc[6], cc[7], cc[8], cc[9]);
        if (Version >= CallingConventionVersion && !r.IsAtEnd)
            CallingConvention = r.ReadDd();
        if (!r.IsAtEnd)
            AbiBits = r.ReadDd();
        if (!r.IsAtEnd)
            AppcallOptions = r.ReadDd();
    }
}
