using System.Buffers;
using System.Text;

namespace IdbParser.Til;

/// <summary>Type string, field names and field comments of one TIL entry.</summary>
public sealed record EncodedType(byte[] TypeString, byte[] FieldNames, byte[] FieldComments);

/// <summary>
/// Encodes a <see cref="TilType"/> as <see cref="TypeDecoder"/> reads it (spec TIL "Type string").
/// Stored type bytes, cm bytes and argument location forms are reused when present.
/// </summary>
public sealed class TypeEncoder
{
    private ArrayBufferWriter<byte> type = new();
    private readonly ArrayBufferWriter<byte> names = new();
    private readonly ArrayBufferWriter<byte> comments = new();
    private readonly List<int> nameEnds = [];
    private readonly List<int> commentEnds = [];
    private int namesEnd;
    private int commentsEnd;
    // Set while a return type is written without its field names and comments (spec TIL "Coverage", field names).
    private int returnTypeDepth;
    private readonly Func<string, uint>? getOrdinal;

    private TypeEncoder(Func<string, uint>? getOrdinal)
    {
        this.getOrdinal = getOrdinal;
    }

    /// <summary>
    /// Encodes <paramref name="value"/>. A by-name reference (not a '=' payload) for which <paramref name="getOrdinal"/>
    /// returns a nonzero ordinal is written as an ordinal reference.
    /// </summary>
    public static EncodedType Encode(TilType value, Func<string, uint>? getOrdinal = null)
    {
        var encoder = new TypeEncoder(getOrdinal);
        encoder.WriteType(value);
        int namesEnd = GetEnd(encoder.namesEnd, encoder.nameEnds, value.StoredNameCount);
        int commentsEnd = GetEnd(encoder.commentsEnd, encoder.commentEnds, value.StoredCommentCount);
        return new EncodedType(
            encoder.type.WrittenSpan.ToArray(),
            encoder.names.WrittenSpan[..namesEnd].ToArray(),
            encoder.comments.WrittenSpan[..commentsEnd].ToArray());
    }

    // Trailing empty strings are dropped unless the decoded entry stored them.
    private static int GetEnd(int lastNonEmptyEnd, List<int> slotEnds, int storedCount)
    {
        if (storedCount <= 0)
            return lastNonEmptyEnd;
        return Math.Max(lastNonEmptyEnd, slotEnds[Math.Min(storedCount, slotEnds.Count) - 1]);
    }

    private void WriteType(TilType value)
    {
        byte typeByte = value.TypeByte != 0 ? value.TypeByte : GetTypeByte(value);
        WriteByte(typeByte);
        switch (value)
        {
            case BasicType:
                if ((typeByte & 0xF) != 0)
                    WriteTah(value.Tah);
                break;
            case PointerType pointer:
                WritePointer(pointer, typeByte);
                break;
            case ArrayType array:
                WriteArray(array, typeByte);
                break;
            case FunctionType function:
                WriteFunction(function);
                break;
            case UdtType udt:
                WriteUdt(udt);
                break;
            case EnumType enumType:
                WriteEnum(enumType);
                break;
            case ReferenceType reference:
                WriteReference(reference);
                break;
            case BitfieldType bitfield:
                WriteDt((bitfield.Width << 1) | (bitfield.IsUnsigned ? 1 : 0));
                WriteTah(bitfield.Tah);
                break;
            default:
                throw new ArgumentException($"unknown type {value.GetType().Name}");
        }
    }

    private static byte GetTypeByte(TilType value)
    {
        int b = value switch
        {
            BasicType basic => GetBasicTypeByte(basic),
            PointerType p => 0x0A | (p.Closure is not null || p.ExplicitSize != 0 ? 3 : (int)p.Width) << 4,
            ArrayType a => a.Base == 0 && a.Count < 0x7FFE ? 0x1B : 0x0B,
            FunctionType f => 0x0C | (int)f.Method << 4,
            UdtType u => u.IsUnion ? 0x1D : 0x0D,
            EnumType => 0x2D,
            ReferenceType r => 0x0D | r.ReferenceKind switch
            {
                ReferenceKind.Struct => 0,
                ReferenceKind.Union => 0x10,
                ReferenceKind.Enum => 0x20,
                _ => 0x30,
            },
            BitfieldType bf => 0x0E | System.Numerics.BitOperations.Log2((uint)bf.StorageSize) << 4,
            _ => throw new ArgumentException($"unknown type {value.GetType().Name}"),
        };
        if (value.IsConst)
            b |= 0x40;
        if (value.IsVolatile)
            b |= 0x80;
        return (byte)b;
    }

    private static int GetBasicTypeByte(BasicType basic) => basic.Kind switch
    {
        TypeKind.Void => 0x01,
        TypeKind.Unknown => basic.Size switch { 1 => 0x11, 4 => 0x21, 16 => 0x31, 2 => 0x10, 8 => 0x20, _ => 0x00 },
        TypeKind.Bool => basic.Size switch { 1 => 0x18, 2 or 8 => 0x28, 4 => 0x38, _ => 0x08 },
        TypeKind.Float => basic.IsSpecialFloat ? 0x39 : basic.IsLongDouble ? 0x29 : basic.Size == 8 ? 0x19 : 0x09,
        _ => (basic.IsInt ? 7 : basic.Size switch { 1 => 2, 2 => 3, 4 => 4, 8 => 5, _ => 6 })
            | (basic.IsChar || basic.IsSegmentRegister ? 3 : (int)basic.Sign) << 4,
    };

    private void WritePointer(PointerType pointer, byte typeByte)
    {
        if ((typeByte >> 4 & 3) == 3)
            WriteByte(pointer.Closure is not null ? TypeStringReader.FahByte : (byte)pointer.ExplicitSize);
        WriteTah(pointer.Tah);
        WriteType(pointer.Target);
        if ((pointer.Tah.Bits & 0x80) != 0)
        {
            WriteType(pointer.ShiftedParent ?? throw new ArgumentException("shifted pointer without a parent"));
            WriteDe(pointer.ShiftedDelta);
        }
    }

    private void WriteArray(ArrayType array, byte typeByte)
    {
        if ((typeByte >> 4 & 1) != 0)
            WriteDt((int)array.Count);
        else
            WriteDa(array.Count, array.Base);
        WriteTah(array.Tah);
        WriteType(array.Element);
    }

    private void WriteFunction(FunctionType function)
    {
        WriteFunctionPrefix(function);
        WriteByte(function.Cm != 0 ? function.Cm : (byte)((int)function.CallingConvention << 4));
        WriteTah(function.Tah);
        var cc = function.CallingConvention;
        bool special = cc is CallingConvention.UserVars or CallingConvention.UserPurge or CallingConvention.UserCall;
        returnTypeDepth++;
        WriteType(function.ReturnType);
        returnTypeDepth--;
        if (special && function.ReturnType is not BasicType { Kind: TypeKind.Void })
            WriteArgLocation(function.ReturnLocation ?? default);
        if (cc != CallingConvention.VoidArg)
        {
            WriteDt(function.Args.Length);
            foreach (var arg in function.Args)
            {
                if (arg.Flags != 0)
                {
                    WriteByte(TypeStringReader.FahByte);
                    WriteDe(arg.Flags);
                }
                WriteName(arg.Name);
                WriteComment(arg.Comment, arg.RawComment);
                WriteType(arg.Type);
                if (special)
                    WriteArgLocation(arg.Location ?? default);
            }
        }
        // The return type's names follow the arguments' names; its type bytes are already written.
        var typeBytes = type;
        type = new ArrayBufferWriter<byte>();
        WriteType(function.ReturnType);
        type = typeBytes;
    }

    // Spoiled registers and attribute bits: 0xA0 + n with n registers (sets the spoiled bit),
    // then 0xAF + bfa for other bits, with bfa bit 7 for a de value and an optional register list.
    private void WriteFunctionPrefix(FunctionType function)
    {
        uint fti = function.RawAttributes;
        var spoiled = function.Spoiled;
        bool listWritten = false;
        if ((fti & (uint)FunctionAttributes.Spoiled) != 0 && spoiled.Length < 0xF)
        {
            WriteByte((byte)(0xA0 | spoiled.Length));
            WriteSpoiled(spoiled);
            listWritten = true;
            fti &= ~(uint)FunctionAttributes.Spoiled;
        }
        bool listPending = !listWritten && spoiled.Length > 0;
        if (fti == 0 && !listPending)
            return;
        WriteByte(0xAF);
        if (!listPending && (fti & ~0x3Eu) == 0)
        {
            WriteByte((byte)(fti >> 1));
            return;
        }
        WriteByte((byte)(0x80 | (listPending ? 1 : 0)));
        WriteDe(fti);
        if (listPending)
        {
            WriteDt(spoiled.Length);
            WriteSpoiled(spoiled);
        }
    }

    private void WriteSpoiled(ReadOnlySpan<SpoiledRegister> spoiled)
    {
        foreach (var r in spoiled)
        {
            if (r.Register < 0xF && r.Size is >= 1 and <= 8)
            {
                WriteByte((byte)((r.Size - 1) << 4 | (r.Register + 1)));
            }
            else if (r.Register < 0x7F)
            {
                WriteByte((byte)(0x80 | r.Register));
                WriteByte(r.Size);
            }
            else
            {
                WriteByte(0xFF);
                WriteDt(r.Register);
                WriteByte(r.Size);
            }
        }
    }

    private void WriteArgLocation(ArgLocation location)
    {
        if (!location.IsLongForm)
        {
            switch (location.Kind)
            {
                case ArgLocationKind.Stack when location.Offset == 0:
                    WriteByte(0x80);
                    return;
                case ArgLocationKind.Register when location.Register is >= 0 and < 0x7F && location.RegisterOffset == 0:
                    WriteByte((byte)(location.Register + 1));
                    return;
                case ArgLocationKind.RegisterPair when location.Register is >= 0 and < 0x7E && location.Register2 is >= 0 and < 0x7F:
                    WriteByte((byte)(0x81 + location.Register));
                    WriteByte((byte)(location.Register2 + 1));
                    return;
            }
        }
        WriteByte(0xFF);
        switch (location.Kind)
        {
            case ArgLocationKind.Scattered:
                var parts = location.Parts ?? [];
                WriteDt(0x80 + parts.Length);
                foreach (var part in parts)
                {
                    WriteArgLocation(part.Location);
                    WriteDt(part.Offset);
                    WriteDe((uint)part.Size);
                }
                return;
            case ArgLocationKind.Stack or ArgLocationKind.Static:
                WriteByte((byte)(0x20 + location.Kind));
                WriteDe64(location.Offset);
                return;
            case ArgLocationKind.Register:
                WriteByte(0x23);
                WriteDt(location.Register);
                WriteDt(location.RegisterOffset);
                return;
            case ArgLocationKind.RegisterPair:
                WriteByte(0x24);
                WriteDt(location.Register);
                WriteDt(location.Register2);
                return;
            case ArgLocationKind.RegisterRelative:
                WriteByte(0x25);
                WriteDt(location.Register);
                WriteDe64(location.Offset);
                return;
            default:
                throw new ArgumentException($"argument location kind {location.Kind} has no stored form");
        }
    }

    private void WriteDe64(long value)
    {
        WriteDe((uint)value);
        WriteDe((uint)((ulong)value >> 32));
    }

    private void WriteUdt(UdtType udt)
    {
        int pack = udt.Pack == 0 ? 0 : System.Numerics.BitOperations.Log2((uint)udt.Pack) + 1;
        WriteDtDe((uint)udt.Members.Length << 3 | (uint)pack, udt.Members.Length == 0);
        WriteSdacl(udt.Tah);
        bool hasRepr = (udt.Tah.Bits & UdtType.UdtMemberRepr) != 0;
        bool isFixed = (udt.Tah.Bits & UdtType.UdtFixed) != 0;
        foreach (var member in udt.Members)
        {
            WriteName(member.Name);
            WriteComment(member.Comment, member.RawComment);
            WriteType(member.Type);
            if (hasRepr)
                WriteValueRepr(member.Repr ?? default);
            WriteSdacl(member.MemberAttributes);
            if (isFixed)
                WriteExtAttr((ulong)member.FixedOffset);
        }
        if (isFixed)
            WriteExtAttr((ulong)udt.FixedSize);
    }

    private void WriteValueRepr(ValueRepr repr)
    {
        WriteExtAttr(repr.Bits);
        switch (repr.Bits & 0xF)
        {
            case 9:
                WriteDe(repr.Info);
                if (repr.Base is ulong offsetBase)
                    WriteExtAttr(offsetBase);
                WriteExtAttr(repr.Target);
                WriteExtAttr(repr.Delta);
                return;
            case 0xA:
            case 0xC:
                WriteDe(repr.Info);
                break;
            case 8:
            case 0xB:
                throw new ArgumentException($"member representation 0x{repr.Bits:X} is not supported");
        }
        if (repr.Table is var (a, b, c))
        {
            WriteDe(a);
            WriteDe(b);
            WriteDe(c);
        }
    }

    private void WriteEnum(EnumType enumType)
    {
        var members = enumType.Members;
        uint count = 0;
        if (!enumType.IsBitmask)
        {
            count = (uint)members.Length;
        }
        else
        {
            foreach (var m in members)
            {
                if (m.IsMask)
                    count++;
            }
        }
        WriteDtDe(count);
        WriteTah(enumType.Tah);
        WriteByte(enumType.Bte != 0 ? enumType.Bte : GetBte(enumType));
        bool wide = (enumType.Tah.Bits & EnumType.Enum64Bit) != 0;
        if (!enumType.IsBitmask)
        {
            ulong previous = 0;
            foreach (var m in members)
            {
                ulong value = GetStoredValue(m);
                WriteDelta(previous, value, wide);
                WriteName(m.Name);
                WriteComment(m.Comment, m.RawComment);
                previous = value;
            }
            return;
        }
        for (int i = 0; i < members.Length;)
        {
            var mask = members[i];
            int end = i + 1;
            while (end < members.Length && !members[end].IsMask)
                end++;
            WriteDt(end - i);
            WriteDelta(0, GetStoredValue(mask), wide);
            WriteName(mask.Name);
            WriteComment(mask.Comment, mask.RawComment);
            ulong previous = 0;
            for (int j = i + 1; j < end; j++)
            {
                ulong value = GetStoredValue(members[j]);
                WriteDelta(previous, value, wide);
                WriteName(members[j].Name);
                WriteComment(members[j].Comment, members[j].RawComment);
                previous = value;
            }
            i = end;
        }
    }

    // The stored value when it truncates to the member value (deltas may carry bits above the enum size).
    private static ulong GetStoredValue(EnumMember member)
    {
        for (int bits = 8; bits < 64; bits *= 2)
        {
            if ((member.StoredValue & ((1UL << bits) - 1)) == member.Value)
                return member.StoredValue;
        }
        return member.Value;
    }

    private static byte GetBte(EnumType enumType)
    {
        int size = enumType.StorageSize == 0 ? 0 : System.Numerics.BitOperations.Log2((uint)enumType.StorageSize) + 1;
        return (byte)(0x80 | size | (enumType.IsBitmask ? 0x10 : 0) | (int)enumType.Format << 5);
    }

    // The low and high halves are separate de values with no carry between them.
    private void WriteDelta(ulong previous, ulong value, bool wide)
    {
        WriteDe((uint)value - (uint)previous);
        if (wide)
            WriteDe((uint)(value >> 32) - (uint)(previous >> 32));
    }

    private void WriteReference(ReferenceType reference)
    {
        if (reference.ReferenceKind == ReferenceKind.Typedef)
        {
            WriteReferenceName(reference);
            WriteTah(reference.Tah);
            return;
        }
        WriteDt(0);
        if (reference.IsTypeStringPayload)
        {
            var inner = new ArrayBufferWriter<byte>();
            inner.GetSpan(1)[0] = 0x3D;
            inner.Advance(1);
            var nameBytes = GetReferenceName(reference);
            WriteDt(inner, nameBytes.Length);
            inner.Write(nameBytes);
            WritePString(inner.WrittenSpan);
        }
        else
        {
            WriteReferenceName(reference);
        }
        WriteSdacl(reference.Tah);
    }

    private void WriteReferenceName(ReferenceType reference) => WritePString(GetReferenceName(reference));

    private byte[] GetReferenceName(ReferenceType reference)
    {
        uint ordinal = reference.Ordinal;
        if (reference.Name is not null)
        {
            ordinal = getOrdinal?.Invoke(reference.Name) ?? 0;
            // A '=' payload keeps its name (observed).
            if (ordinal == 0 || reference.IsTypeStringPayload)
                return Encoding.UTF8.GetBytes(reference.Name);
        }
        var buffer = new ArrayBufferWriter<byte>();
        buffer.GetSpan(1)[0] = (byte)'#';
        buffer.Advance(1);
        WriteDe(buffer, ordinal);
        return buffer.WrittenSpan.ToArray();
    }

    private void WriteName(string? name)
    {
        if (returnTypeDepth > 0)
            return;
        WritePString(names, name is null ? [] : Encoding.UTF8.GetBytes(name));
        nameEnds.Add(names.WrittenCount);
        if (name is not null)
            namesEnd = names.WrittenCount;
    }

    private void WriteComment(string? comment, byte[]? raw)
    {
        if (returnTypeDepth > 0)
            return;
        WritePString(comments, raw ?? (comment is null ? [] : Encoding.UTF8.GetBytes(comment)));
        commentEnds.Add(comments.WrittenCount);
        if (comment is not null || raw is not null)
            commentsEnd = comments.WrittenCount;
    }

    private void WriteTah(TypeAttributes attributes)
    {
        if (attributes == default)
            return;
        WriteByte(TypeStringReader.TahByte);
        WriteAttributeBody(attributes);
    }

    // SDACL short form: one byte 11xx000x holding bits - 1 for bits 1 to 7; code 7 (0xF1) means the bits follow.
    private void WriteSdacl(TypeAttributes attributes)
    {
        if (attributes == default)
            return;
        uint bits = GetAttributeBits(attributes);
        if (bits is >= 1 and <= 7)
        {
            uint code = bits - 1;
            WriteByte((byte)(0xC0 | (code & 1) | (code >> 1 & 3) << 4));
            return;
        }
        WriteByte(0xF1);
        WriteAttributeBody(attributes);
    }

    private static uint GetAttributeBits(TypeAttributes attributes) =>
        attributes.Extras is null ? attributes.Bits : attributes.Bits | TypeAttributes.HasExtra;

    private void WriteAttributeBody(TypeAttributes attributes)
    {
        uint bits = GetAttributeBits(attributes);
        do
        {
            byte b = (byte)(bits & 0x7F);
            bits >>= 7;
            WriteByte(bits != 0 ? (byte)(b | 0x80) : b);
        }
        while (bits != 0);
        if (attributes.Extras is not { } extras)
            return;
        WriteDt(extras.Length);
        foreach (var extra in extras)
        {
            WritePString(Encoding.UTF8.GetBytes(extra.Key));
            WritePString(extra.Value);
        }
    }

    // Extended value: dt mask of the stored bytes; 0x100 inverts, 0x200 is 0xFFFFFFFF, 0x400 all ones.
    private void WriteExtAttr(ulong value)
    {
        if (value == ulong.MaxValue)
        {
            WriteDt(0x400);
            return;
        }
        if (value == uint.MaxValue)
        {
            WriteDt(0x200);
            return;
        }
        int plain = GetByteMask(value);
        int inverted = GetByteMask(~value);
        bool invert = System.Numerics.BitOperations.PopCount((uint)inverted) < System.Numerics.BitOperations.PopCount((uint)plain);
        ulong stored = invert ? ~value : value;
        int mask = invert ? inverted : plain;
        WriteDt(invert ? mask | 0x100 : mask);
        for (int i = 0; i < 8; i++)
        {
            if ((mask >> i & 1) != 0)
                WriteByte((byte)(stored >> (i * 8)));
        }
    }

    private static int GetByteMask(ulong value)
    {
        int mask = 0;
        for (int i = 0; i < 8; i++)
        {
            if ((value >> (i * 8) & 0xFF) != 0)
                mask |= 1 << i;
        }
        return mask;
    }

    // da: a count below 2^14 with base 0 is one or two 7-bit groups with bit 7 set. Otherwise four
    // groups of base >> 4, a byte 0x80 | count bits 28-30 << 4 | base low bits, and four count groups.
    private void WriteDa(uint count, uint arrayBase)
    {
        if (arrayBase == 0 && count < 1u << 14)
        {
            if (count >= 0x80)
                WriteByte((byte)(0x80 | count >> 7));
            WriteByte((byte)(0x80 | (count & 0x7F)));
            return;
        }
        uint high = arrayBase >> 4;
        for (int i = 3; i >= 0; i--)
            WriteByte((byte)(0x80 | (high >> (7 * i) & 0x7F)));
        WriteByte((byte)(0x80 | (count >> 28 & 7) << 4 | (arrayBase & 0xF)));
        for (int i = 3; i >= 0; i--)
            WriteByte((byte)(0x80 | (count >> (7 * i) & 0x7F)));
    }

    // A struct with no members always takes the long form, even with a pack value.
    private void WriteDtDe(uint value, bool forceLong = false)
    {
        if (!forceLong && value is > 0 and < 0x7FFE)
        {
            WriteDt((int)value);
            return;
        }
        WriteDt(0x7FFE);
        WriteDe(value);
    }

    private void WriteDt(int value) => WriteDt(type, value);

    private void WriteDe(uint value) => WriteDe(type, value);

    private void WritePString(ReadOnlySpan<byte> bytes) => WritePString(type, bytes);

    private void WriteByte(byte value)
    {
        type.GetSpan(1)[0] = value;
        type.Advance(1);
    }

    private static void WritePString(ArrayBufferWriter<byte> output, ReadOnlySpan<byte> bytes)
    {
        WriteDt(output, bytes.Length);
        output.Write(bytes);
    }

    /// <summary>dt: value + 1 in one byte below 0x80, else two bytes (low 7 bits with bit 7 set, then the rest).</summary>
    internal static void WriteDt(IBufferWriter<byte> output, int value)
    {
        int v = value + 1;
        if (value < 0 || v >> 7 > 0xFF)
            throw new ArgumentOutOfRangeException(nameof(value), $"dt value {value} out of range");
        if (v < 0x80)
        {
            output.GetSpan(1)[0] = (byte)v;
            output.Advance(1);
            return;
        }
        var d = output.GetSpan(2);
        d[0] = (byte)(0x80 | (v & 0x7F));
        d[1] = (byte)(v >> 7);
        output.Advance(2);
    }

    /// <summary>de: 7-bit groups with bit 7 set, then the low 6 bits with bit 6 set (never a zero byte).</summary>
    internal static void WriteDe(IBufferWriter<byte> output, uint value)
    {
        Span<byte> bytes = stackalloc byte[5];
        int n = 0;
        uint rest = value >> 6;
        while (rest != 0)
        {
            bytes[n++] = (byte)(0x80 | (rest & 0x7F));
            rest >>= 7;
        }
        bytes[..n].Reverse();
        bytes[n++] = (byte)(0x40 | (value & 0x3F));
        output.Write(bytes[..n]);
    }
}
