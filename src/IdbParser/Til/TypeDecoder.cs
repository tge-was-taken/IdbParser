using System.Text;

namespace IdbParser.Til;

/// <summary>Bytes of the type string, field names and field comments that a decode consumed.</summary>
public readonly record struct DecodedLengths(int TypeString, int FieldNames, int FieldComments);

/// <summary>Decodes a type string with its field names and comments (spec TIL "Type string").</summary>
internal ref struct TypeDecoder
{
    private TypeStringReader reader;
    private TypeStringReader names;
    private TypeStringReader comments;
    private readonly TilHeader header;
    private int nameCount;
    private int commentCount;

    private TypeDecoder(TilHeader header, ReadOnlySpan<byte> type, ReadOnlySpan<byte> fieldNames, ReadOnlySpan<byte> fieldComments)
    {
        this.header = header;
        reader = new TypeStringReader(type);
        names = new TypeStringReader(fieldNames);
        comments = new TypeStringReader(fieldComments);
    }

    public static TilType Decode(TilHeader header, ReadOnlySpan<byte> type, ReadOnlySpan<byte> fieldNames, ReadOnlySpan<byte> fieldComments) =>
        Decode(header, type, fieldNames, fieldComments, out _);

    public static TilType Decode(TilHeader header, ReadOnlySpan<byte> type, ReadOnlySpan<byte> fieldNames, ReadOnlySpan<byte> fieldComments,
        out DecodedLengths consumed)
    {
        var decoder = new TypeDecoder(header, type, fieldNames, fieldComments);
        var result = decoder.ReadType();
        result.StoredNameCount = decoder.nameCount;
        result.StoredCommentCount = decoder.commentCount;
        consumed = new DecodedLengths(decoder.reader.Position, decoder.names.Position, decoder.comments.Position);
        return result;
    }

    private string? NextName()
    {
        if (names.IsAtEnd)
            return null;
        var bytes = names.ReadPString();
        nameCount++;
        return bytes.IsEmpty ? null : Encoding.UTF8.GetString(bytes);
    }

    // Comments starting with a control byte are tagged values, not text: they are returned in raw.
    private string? NextComment(out byte[]? raw)
    {
        raw = null;
        if (comments.IsAtEnd)
            return null;
        var bytes = comments.ReadPString();
        commentCount++;
        if (bytes.IsEmpty)
            return null;
        if (bytes[0] < 0x20)
        {
            raw = bytes.ToArray();
            return null;
        }
        return Encoding.UTF8.GetString(bytes);
    }

    private TilType ReadType()
    {
        int start = reader.Position;
        byte b = reader.ReadByte();
        var type = ReadTypeBody(b);
        type.TypeByte = b;
        type.SourceOffset = start;
        type.SourceLength = reader.Position - start;
        return type;
    }

    private TilType ReadTypeBody(byte b)
    {
        int baseType = b & 0x0F;
        int flags = b >> 4 & 3;
        bool isConst = (b & 0x40) != 0;
        bool isVolatile = (b & 0x80) != 0;
        switch (baseType)
        {
            case <= 9:
                var basic = ReadBasic(baseType, flags, isConst, isVolatile);
                if (baseType != 0)
                    basic.Tah = reader.ReadTah();
                return basic;
            case 0xA:
                return ReadPointer(flags, isConst, isVolatile);
            case 0xB:
                return ReadArray(flags, isConst, isVolatile);
            case 0xC:
                return ReadFunction(flags, isConst, isVolatile);
            case 0xD:
                return flags switch
                {
                    0 => ReadUdt(false, isConst, isVolatile),
                    1 => ReadUdt(true, isConst, isVolatile),
                    2 => ReadEnum(isConst, isVolatile),
                    _ => ReadTypedef(isConst, isVolatile),
                };
            case 0xE:
                return ReadBitfield(flags, isConst, isVolatile);
            default:
                throw new InvalidDataException($"reserved type byte 0x{b:X2} at {reader.Position - 1}");
        }
    }

    private BasicType ReadBasic(int baseType, int flags, bool isConst, bool isVolatile) => baseType switch
    {
        0 => new BasicType(TypeKind.Unknown, flags switch { 1 => 2, 2 => 8, _ => 0 }) { IsConst = isConst, IsVolatile = isVolatile },
        1 when flags == 0 => new BasicType(TypeKind.Void, 0) { IsConst = isConst, IsVolatile = isVolatile },
        1 => new BasicType(TypeKind.Unknown, flags switch { 1 => 1, 2 => 4, _ => 16 }) { IsConst = isConst, IsVolatile = isVolatile },
        8 => new BasicType(TypeKind.Bool, flags switch { 1 => 1, 2 => header.PointerSize == 8 ? 8 : 2, 3 => 4, _ => 0 })
        { IsConst = isConst, IsVolatile = isVolatile },
        9 => new BasicType(TypeKind.Float, flags switch { 0 => 4, 1 => 8, _ => 0 })
        {
            IsLongDouble = flags == 2,
            IsSpecialFloat = flags == 3,
            IsConst = isConst,
            IsVolatile = isVolatile,
        },
        _ => ReadInteger(baseType, flags, isConst, isVolatile),
    };

    private static BasicType ReadInteger(int baseType, int flags, bool isConst, bool isVolatile)
    {
        int size = baseType switch { 2 => 1, 3 => 2, 4 => 4, 5 => 8, 6 => 16, _ => 0 };
        return new BasicType(TypeKind.Integer, size)
        {
            Sign = flags switch { 1 => IntegerSign.Signed, 2 => IntegerSign.Unsigned, _ => IntegerSign.Unknown },
            IsChar = flags == 3 && baseType == 2,
            IsSegmentRegister = flags == 3 && baseType == 7,
            IsInt = baseType == 7,
            IsConst = isConst,
            IsVolatile = isVolatile,
        };
    }

    private PointerType ReadPointer(int flags, bool isConst, bool isVolatile)
    {
        bool isClosure = false;
        int explicitSize = 0;
        if (flags == 3)
        {
            byte next = reader.ReadByte();
            if (next == TypeStringReader.FahByte)
                isClosure = true;
            else
                explicitSize = next;
        }
        var tah = reader.ReadTah();
        uint attrs = tah.Bits;
        var target = ReadType();
        TilType? parent = null;
        uint delta = 0;
        if ((attrs & 0x80) != 0)
        {
            parent = ReadType();
            delta = reader.ReadDe();
        }
        return new PointerType(target)
        {
            Width = flags switch { 1 => PointerWidth.Near, 2 => PointerWidth.Far, _ => PointerWidth.Default },
            Closure = isClosure ? target : null,
            ExplicitSize = explicitSize,
            Modifier = (PointerModifier)(attrs >> 5 & 3),
            ShiftedParent = parent,
            ShiftedDelta = delta,
            OriginalTypedef = tah.GetExtra("__org_typedef") is { } typedefName ? Encoding.UTF8.GetString(typedefName) : null,
            OriginalArrayCount = tah.GetExtra("__org_arrdim") is { } dim ? DecodeAttributeNumber(dim) : null,
            IsConst = isConst,
            IsVolatile = isVolatile,
            Tah = tah,
        };
    }

    private ArrayType ReadArray(int flags, bool isConst, bool isVolatile)
    {
        uint count, arrayBase = 0;
        if ((flags & 1) != 0)
            count = (uint)reader.ReadDt();
        else
            (count, arrayBase) = reader.ReadDa();
        var attrs = reader.ReadTah();
        var element = ReadType();
        return new ArrayType(element, count)
        {
            Base = arrayBase,
            Alignment = attrs.GetAlignment(),
            IsConst = isConst,
            IsVolatile = isVolatile,
            Tah = attrs,
        };
    }

    private FunctionType ReadFunction(int flags, bool isConst, bool isVolatile)
    {
        uint fti = 0;
        var spoiled = new List<SpoiledRegister>();
        byte cm = reader.ReadByte();
        while ((cm & 0xF0) == 0xA0)
        {
            int n = cm & 0xF;
            if (n == 0xF)
            {
                byte bfa = reader.ReadByte();
                if ((bfa & 0x80) == 0)
                {
                    fti |= (uint)(bfa & 0x1F) << 1;
                }
                else
                {
                    fti |= reader.ReadDe();
                    if ((bfa & 1) != 0)
                        ReadSpoiled(reader.ReadDt(), spoiled);
                }
            }
            else
            {
                fti |= (uint)FunctionAttributes.Spoiled;
                ReadSpoiled(n, spoiled);
            }
            cm = reader.ReadByte();
        }
        var tah = reader.ReadTah();
        var cc = (CallingConvention)(cm >> 4);
        bool special = cc is CallingConvention.UserVars or CallingConvention.UserPurge or CallingConvention.UserCall;
        var returnType = ReadType();
        ArgLocation? returnLocation = null;
        if (special && returnType is not BasicType { Kind: TypeKind.Void })
            returnLocation = ReadArgLocation();

        FunctionArg[] args = [];
        if (cc != CallingConvention.VoidArg && !reader.IsAtEnd)
        {
            int count = reader.ReadDt();
            args = new FunctionArg[count];
            for (int i = 0; i < count; i++)
            {
                uint argFlags = 0;
                // Argument flags (0xFF + de) precede the argument they belong to.
                if (reader.Peek() == TypeStringReader.FahByte)
                {
                    reader.ReadByte();
                    argFlags = reader.ReadDe();
                }
                string? name = NextName();
                string? comment = NextComment(out byte[]? rawComment);
                var type = ReadType();
                ArgLocation? location = special ? ReadArgLocation() : null;
                args[i] = new FunctionArg(name, type) { Comment = comment, RawComment = rawComment, Location = location, Flags = argFlags };
            }
        }
        return new FunctionType(cc, returnType, args)
        {
            Method = (CallMethod)flags,
            Attributes = (FunctionAttributes)(fti & 0xFFFF),
            Spoiled = [.. spoiled],
            ReturnLocation = returnLocation,
            Cm = cm,
            RawAttributes = fti,
            IsConst = isConst,
            IsVolatile = isVolatile,
            Tah = tah,
        };
    }

    private void ReadSpoiled(int count, List<SpoiledRegister> spoiled)
    {
        for (int i = 0; i < count; i++)
        {
            byte b = reader.ReadByte();
            if ((b & 0x80) != 0)
            {
                ushort reg = b == 0xFF ? (ushort)reader.ReadDt() : (ushort)(b & 0x7F);
                spoiled.Add(new SpoiledRegister(reg, reader.ReadByte()));
            }
            else
            {
                spoiled.Add(new SpoiledRegister((ushort)Math.Max((b & 0xF) - 1, 0), (byte)((b >> 4) + 1)));
            }
        }
    }

    private ArgLocation ReadArgLocation()
    {
        byte t = reader.ReadByte();
        if (t != 0xFF)
        {
            int reg = t & 0x7F;
            if (t <= 0x80)
                return reg == 0 ? new ArgLocation(1, 0, 0) : new ArgLocation(3, (uint)(reg - 1), 0);
            byte c = reader.ReadByte();
            return c == 0 ? new ArgLocation(0, 0, 0) : new ArgLocation(4, (uint)reg, (uint)(c - 1));
        }
        int kind = reader.ReadDt();
        var location = ReadLongArgLocation(kind);
        return location with { Code = kind };
    }

    private ArgLocation ReadLongArgLocation(int kind)
    {
        switch (kind & 0xF)
        {
            case 0:
                return new ArgLocation(0, 0, 0);
            case 1:
            case 6:
                return new ArgLocation((byte)(kind & 0xF), reader.ReadDe(), 0);
            case 2:
                int count = kind >> 5 & 7;
                var parts = new ArgLocationPart[count];
                for (int i = 0; i < count; i++)
                    parts[i] = new ArgLocationPart(reader.ReadDt(), reader.ReadDt(), reader.ReadDt());
                return new ArgLocation(2, (uint)count, 0) { Parts = parts };
            case 3:
            case 4:
                return new ArgLocation((byte)(kind & 0xF), (uint)reader.ReadDt(), 0);
            case 5:
                uint register = (uint)reader.ReadDt();
                return new ArgLocation(5, register, reader.ReadDe());
            default:
                throw new InvalidDataException($"custom argument location 0x{kind:X}");
        }
    }

    private TilType ReadUdt(bool isUnion, bool isConst, bool isVolatile)
    {
        uint n = reader.ReadDtDe(out bool isReference);
        if (isReference)
            return ReadReference(isUnion ? ReferenceKind.Union : ReferenceKind.Struct, isConst, isVolatile);
        int pack = (int)(n & 7);
        int count = (int)(n >> 3);
        var attrs = reader.ReadSdacl();
        bool isFixed = (attrs.Bits & UdtType.UdtFixed) != 0;
        bool hasRepr = (attrs.Bits & UdtType.UdtMemberRepr) != 0;
        var members = new UdtMember[count];
        for (int i = 0; i < count; i++)
        {
            string? name = NextName();
            string? comment = NextComment(out byte[]? rawComment);
            var type = ReadType();
            ValueRepr? repr = hasRepr ? ReadValueRepr() : null;
            var memberAttrs = reader.ReadSdacl();
            long offset = isFixed ? (long)reader.ReadExtAttr() : -1;
            members[i] = new UdtMember(name, type)
            {
                Comment = comment,
                RawComment = rawComment,
                Alignment = memberAttrs.GetAlignment(),
                Attributes = memberAttrs.Bits & ~TypeAttributes.AlignMask,
                MemberAttributes = memberAttrs,
                FixedOffset = offset,
                Repr = repr,
            };
        }
        long fixedSize = isFixed ? (long)reader.ReadExtAttr() : -1;
        return new UdtType(isUnion, members)
        {
            Pack = pack == 0 ? 0 : 1 << (pack - 1),
            Alignment = attrs.GetAlignment(),
            Attributes = attrs.Bits & ~TypeAttributes.AlignMask,
            FixedSize = fixedSize,
            IsConst = isConst,
            IsVolatile = isVolatile,
            Tah = attrs,
        };
    }

    private ValueRepr ReadValueRepr()
    {
        ulong bits = reader.ReadExtAttr();
        switch (bits & 0xF)
        {
            case 9:
                // Offset: refinfo flags; a base follows unless RVAOFF or SELFREF; then target, delta.
                uint flags = reader.ReadDe();
                ulong? offsetBase = (flags & 0x1010) == 0 ? reader.ReadExtAttr() : null;
                ulong target = reader.ReadExtAttr();
                ulong delta = reader.ReadExtAttr();
                return new ValueRepr(bits, flags, target, delta) { Base = offsetBase };
            case 0xA:
            case 0xC:
                uint info = reader.ReadDe();
                return new ValueRepr(bits, info, 0, 0) { Table = ReadTableForm(bits) };
            case 8:
            case 0xB:
                throw new InvalidDataException($"member representation 0x{bits:X} is not supported");
            default:
                return new ValueRepr(bits, 0, 0, 0) { Table = ReadTableForm(bits) };
        }
    }

    private (uint, uint, uint)? ReadTableForm(ulong bits)
    {
        if ((bits & 0x1000) == 0)
            return null;
        return (reader.ReadDe(), reader.ReadDe(), reader.ReadDe());
    }

    private TilType ReadEnum(bool isConst, bool isVolatile)
    {
        uint count = reader.ReadDtDe(out bool isReference);
        if (isReference)
            return ReadReference(ReferenceKind.Enum, isConst, isVolatile);
        var tah = reader.ReadTah();
        uint attrs = tah.Bits;
        byte bte = reader.ReadByte();
        int sizeCode = bte & 7;
        int storage = sizeCode == 0 ? 0 : 1 << (sizeCode - 1);
        int effective = storage != 0 ? storage : header.SizeEnum != 0 ? header.SizeEnum : 4;
        ulong mask = effective >= 8 ? ulong.MaxValue : (1UL << (effective * 8)) - 1;
        bool wide = (attrs & EnumType.Enum64Bit) != 0;
        bool bitmask = (bte & 0x10) != 0;
        var members = new List<EnumMember>((int)Math.Min(count, 4096));
        if (!bitmask)
        {
            ulong value = 0;
            for (uint i = 0; i < count; i++)
            {
                value = AddDelta(value, ReadDelta(wide));
                members.Add(new EnumMember(NextName(), value & mask) { Comment = NextComment(out byte[]? raw), RawComment = raw, StoredValue = value });
            }
        }
        else
        {
            for (uint g = 0; g < count; g++)
            {
                int groupSize = reader.ReadDt();
                ulong storedMask = ReadDelta(wide);
                ulong groupMask = storedMask & mask;
                members.Add(new EnumMember(NextName(), groupMask)
                {
                    Comment = NextComment(out byte[]? raw), RawComment = raw, Mask = groupMask, IsMask = true, StoredValue = storedMask,
                });
                ulong value = 0;
                for (int i = 1; i < groupSize; i++)
                {
                    value = AddDelta(value, ReadDelta(wide));
                    members.Add(new EnumMember(NextName(), value & mask)
                    {
                        Comment = NextComment(out byte[]? memberRaw), RawComment = memberRaw, Mask = groupMask, StoredValue = value,
                    });
                }
            }
        }
        return new EnumType([.. members])
        {
            IsBitmask = bitmask,
            StorageSize = storage,
            Format = (EnumFormat)(bte >> 5 & 3),
            Attributes = attrs,
            Bte = bte,
            IsConst = isConst,
            IsVolatile = isVolatile,
            Tah = tah,
        };
    }

    // A number in an extended attribute value: a 0xAC byte, then a dd with each zero byte written
    // as 0xAC (type strings cannot hold zero bytes).
    private static uint? DecodeAttributeNumber(byte[] value)
    {
        if (value.Length < 2 || value[0] != 0xAC)
            return null;
        var bytes = value[1..];
        for (int i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] == 0xAC)
                bytes[i] = 0;
        }
        try
        {
            return new PackedReader(bytes).ReadDd();
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }

    // 64-bit enums store the low and high 32 bits as two de values.
    private ulong ReadDelta(bool wide)
    {
        uint low = reader.ReadDe();
        uint high = wide ? reader.ReadDe() : 0;
        return (ulong)high << 32 | low;
    }

    // The low and high halves accumulate separately: a carry out of the low half is dropped.
    private static ulong AddDelta(ulong value, ulong delta) =>
        (ulong)((uint)(value >> 32) + (uint)(delta >> 32)) << 32 | (uint)((uint)value + (uint)delta);

    private ReferenceType ReadTypedef(bool isConst, bool isVolatile)
    {
        var reference = ParseReferenceName(reader.ReadPString(), ReferenceKind.Typedef, isConst, isVolatile, false);
        reference.Tah = reader.ReadTah();
        return reference;
    }

    private ReferenceType ReadReference(ReferenceKind kind, bool isConst, bool isVolatile)
    {
        var payload = reader.ReadPString();
        // The payload may be a whole typedef type string: '=' (0x3D) + p_string name.
        bool typeStringPayload = payload.Length > 0 && payload[0] == 0x3D;
        if (typeStringPayload)
        {
            var inner = new TypeStringReader(payload[1..]);
            payload = inner.ReadPString();
            if (inner.Remaining != 0)
                throw new InvalidDataException($"{inner.Remaining} bytes after the name in a '=' reference payload");
        }
        var reference = ParseReferenceName(payload, kind, isConst, isVolatile, typeStringPayload);
        reference.Tah = reader.ReadSdacl();
        return reference;
    }

    private static ReferenceType ParseReferenceName(ReadOnlySpan<byte> name, ReferenceKind kind, bool isConst, bool isVolatile, bool typeStringPayload)
    {
        if (name.Length > 1 && name[0] == (byte)'#')
        {
            var ordinalReader = new TypeStringReader(name[1..]);
            uint ordinal = ordinalReader.ReadDe();
            return new ReferenceType(kind, null, ordinal) { IsConst = isConst, IsVolatile = isVolatile, IsTypeStringPayload = typeStringPayload };
        }
        return new ReferenceType(kind, Encoding.UTF8.GetString(name), 0) { IsConst = isConst, IsVolatile = isVolatile, IsTypeStringPayload = typeStringPayload };
    }

    private BitfieldType ReadBitfield(int flags, bool isConst, bool isVolatile)
    {
        int value = reader.ReadDt();
        var tah = reader.ReadTah();
        return new BitfieldType(value >> 1, (value & 1) != 0, 1 << flags) { IsConst = isConst, IsVolatile = isVolatile, Tah = tah };
    }
}
