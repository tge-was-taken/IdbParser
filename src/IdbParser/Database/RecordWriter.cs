using System.Buffers;

namespace IdbParser.Database;

/// <summary>
/// Encodes typed netnode records in the stored form their readers decode (spec: Segments,
/// Functions, Root Node packed idainfo, ID2). Each Write returns the bytes written.
/// </summary>
public static class RecordWriter
{
    private const int SegmentEaFields = 6;
    private const int SegmentDdFields = 6;
    private const int SegmentRegisterSlots = 16;
    private const int IdaInfoHeaderLength = 5;
    private const int CompilerLength = 10;

    public static int GetMaxSegmentLength(int wordSize) =>
        (SegmentEaFields + SegmentRegisterSlots) * PackedWriter.GetEaMaxLength(wordSize) + (SegmentDdFields + 1) * PackedWriter.MaxDdLength;

    public static int WriteSegment(in Segment segment, int wordSize, Span<byte> destination)
    {
        var w = new PackedWriter(destination);
        w.WriteEa(segment.Start, wordSize);
        w.WriteEa(segment.End - segment.Start, wordSize);
        w.WriteEa(segment.NameId, wordSize);
        w.WriteEa(segment.ClassId, wordSize);
        w.WriteEa(segment.OrgBase, wordSize);
        w.WriteDd(segment.Flags);
        w.WriteDd(segment.Align);
        w.WriteDd(segment.Combination);
        w.WriteDd(segment.Permissions);
        w.WriteDd(segment.Bitness);
        w.WriteDd(segment.Type);
        w.WriteEa(segment.Selector, wordSize);
        for (int i = 0; i < segment.DefaultRegisterCount; i++)
            w.WriteEa(segment.DefaultRegisters[i], wordSize);
        if (segment.HasColor)
            w.WriteDd(segment.Color + 1);
        return w.Position;
    }

    public static int GetMaxFunctionChunkLength(int wordSize) =>
        7 * PackedWriter.GetEaMaxLength(wordSize) + 8 * PackedWriter.MaxDwLength + PackedWriter.MaxDdLength + PackedWriter.MaxDqLength;

    public static int WriteFunctionChunk(in FunctionChunk chunk, int wordSize, Span<byte> destination)
    {
        var w = new PackedWriter(destination);
        w.WriteEa(chunk.Start, wordSize);
        w.WriteEa(chunk.End - chunk.Start, wordSize);
        w.WriteDw((ushort)chunk.Flags);
        if (chunk.IsTail)
        {
            w.WriteEa(chunk.Start - chunk.Owner, wordSize);
            if (chunk.HasTailReferers)
            {
                w.WriteDw(chunk.TailReferers);
                if (chunk.TailReferers == 0 && chunk.TailZeroValue is uint zero)
                    w.WriteDd(zero);
            }
        }
        else if (chunk.HasFrameFields)
        {
            w.WriteEa(chunk.FrameRaw, wordSize);
            w.WriteEa(chunk.FrameSize, wordSize);
            w.WriteDw(chunk.SavedRegsSize);
            w.WriteEa(chunk.ArgsSize, wordSize);
            w.WriteDw(chunk.PointCount);
            w.WriteDw(chunk.RegisterVariableCount);
            w.WriteDw(chunk.LocalLabelCount);
            w.WriteDw(chunk.RegisterArgumentCount);
            w.WriteDd(chunk.Color + 1);
            w.WriteDw(chunk.TailCount);
            w.WriteEa(chunk.FramePointerDelta, wordSize);
        }
        if (chunk.HasFullFlags)
            w.WriteDq((ulong)chunk.Flags);
        return w.Position;
    }

    public static int GetMaxIdaInfoLength(IdaInfo info, int wordSize) =>
        IdaInfoHeaderLength + info.ProcessorName.Length + (info.NameField?.Length ?? 0) + info.StringLiteralPrefix.Length
        + 22 * PackedWriter.GetEaMaxLength(wordSize) + 20 * PackedWriter.MaxDdLength + 10 * PackedWriter.MaxDwLength + 32 + CompilerLength;

    /// <summary>Packed idainfo record from "IDA"; the display fields are written only when the compiler bytes were read.</summary>
    public static int WriteIdaInfo(IdaInfo info, int wordSize, Span<byte> destination)
    {
        "IDA"u8.CopyTo(destination);
        destination[3] = (byte)info.Version;
        destination[4] = (byte)(info.Version >> 8);
        var w = new PackedWriter(destination[IdaInfoHeaderLength..]);
        w.WriteDd((uint)info.ProcessorName.Length);
        w.WriteBytes(info.ProcessorName);
        w.WriteDw(info.GenFlags);
        w.WriteDd(info.Lflags);
        w.WriteDd(info.DatabaseChangeCount);
        w.WriteDw(info.FileType);
        w.WriteDw(info.OsType);
        w.WriteDw(info.AppType);
        w.WriteDw(info.AsmType);
        w.WriteByte(info.SpecialSegmentSize);
        w.WriteDd(info.Af);
        w.WriteDd(info.Af2);
        foreach (ulong ea in (ReadOnlySpan<ulong>)[
            info.BaseAddress, info.StartSs, info.StartCs, info.StartIp, info.StartEa, info.StartSp, info.Main,
            info.MinEa, info.MaxEa, info.OriginalMinEa, info.OriginalMaxEa, info.LowOffset, info.HighOffset,
            info.MaxRef, info.PrivateRangeStart, info.PrivateRangeSize, info.NetDelta])
            w.WriteEa(ea, wordSize);
        if (info.Compiler is CompilerInfo cc)
            WriteIdaInfoDisplay(info, cc, wordSize, ref w);
        return IdaInfoHeaderLength + w.Position;
    }

    private static void WriteIdaInfoDisplay(IdaInfo info, in CompilerInfo cc, int wordSize, ref PackedWriter w)
    {
        w.WriteByte(info.XrefNum);
        w.WriteByte(info.TypeXrefNum);
        w.WriteByte(info.RefCommentNum);
        w.WriteByte(info.XrefFlags);
        w.WriteDw(info.MaxAutoNameLength);
        if (info.NameField is byte[] nameField)
        {
            w.WriteDd((uint)nameField.Length);
            w.WriteBytes(nameField);
            w.WriteByte(info.NameFieldTrailer);
        }
        w.WriteByte(info.NameType);
        w.WriteDd(info.ShortDemangledNames);
        w.WriteDd(info.LongDemangledNames);
        w.WriteByte(info.DemangledNames);
        w.WriteByte(info.ListNames);
        w.WriteByte(info.Indent);
        w.WriteByte(info.CommentIndent);
        w.WriteDw(info.Margin);
        w.WriteDw(info.XrefMargin);
        w.WriteDd(info.OutputFlags);
        w.WriteByte(info.CommentFlags);
        w.WriteByte(info.Limiter);
        w.WriteDw(info.BinaryPrefixSize);
        w.WriteByte(info.PrefixFlags);
        w.WriteByte(info.StringLiteralFlags);
        w.WriteByte(info.StringLiteralBreak);
        w.WriteByte(info.StringLiteralZeroes);
        w.WriteDd(info.StringType);
        w.WriteDd((uint)info.StringLiteralPrefix.Length);
        w.WriteBytes(info.StringLiteralPrefix);
        w.WriteEa(info.StringLiteralSerial, wordSize);
        w.WriteEa(info.DataTypes, wordSize);
        w.WriteByte((byte)((byte)cc.Id | (cc.Guessed ? 0x80 : 0)));
        w.WriteBytes([cc.Cm, cc.SizeInt, cc.SizeBool, cc.SizeEnum, cc.DefaultAlign, cc.SizeShort, cc.SizeLong, cc.SizeLongLong, cc.SizeLongDouble]);
        if (info.CallingConvention is uint callcnv)
            w.WriteDd(callcnv);
        if (info.AbiBits is uint abi)
            w.WriteDd(abi);
        if (info.AppcallOptions is uint appcall)
            w.WriteDd(appcall);
    }

    public static int GetMaxSparseFlagsLength(int wordSize) => 2 * PackedWriter.GetEaMaxLength(wordSize) + PackedWriter.MaxDdLength;

    /// <summary>ID2 entry: address delta from <paramref name="previous"/>, flags, length.</summary>
    public static int WriteSparseFlags(in SparseFlags entry, ulong previous, int wordSize, Span<byte> destination)
    {
        var w = new PackedWriter(destination);
        w.WriteEa(entry.Start - previous, wordSize);
        w.WriteDd(entry.Flags);
        w.WriteEa(entry.Length, wordSize);
        return w.Position;
    }

    /// <summary>Altval as stored: little-endian word.</summary>
    public static int WriteAltval(ulong value, int wordSize, Span<byte> destination)
    {
        if (wordSize == 8)
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(destination, value);
        else
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(destination, (uint)value);
        return wordSize;
    }

    /// <summary>
    /// Text supval: names and import names end with a NUL; entry point forwarders ('F') have none.
    /// </summary>
    public static int WriteText(ReadOnlySpan<byte> text, bool terminate, Span<byte> destination)
    {
        text.CopyTo(destination);
        if (!terminate)
            return text.Length;
        destination[text.Length] = 0;
        return text.Length + 1;
    }

    public static void WriteSegment(in Segment segment, int wordSize, IBufferWriter<byte> output) =>
        output.Advance(WriteSegment(segment, wordSize, output.GetSpan(GetMaxSegmentLength(wordSize))));

    public static void WriteFunctionChunk(in FunctionChunk chunk, int wordSize, IBufferWriter<byte> output) =>
        output.Advance(WriteFunctionChunk(chunk, wordSize, output.GetSpan(GetMaxFunctionChunkLength(wordSize))));

    public static void WriteIdaInfo(IdaInfo info, int wordSize, IBufferWriter<byte> output) =>
        output.Advance(WriteIdaInfo(info, wordSize, output.GetSpan(GetMaxIdaInfoLength(info, wordSize))));
}
