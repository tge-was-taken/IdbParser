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
    // Set while a return type is read without its field names and comments (spec TIL "Coverage", field names).
    private int returnTypeDepth;
    private int commentCount;
    private int locationDepth;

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
        if (returnTypeDepth > 0 || names.IsAtEnd)
            return null;
        var bytes = names.ReadPString();
        nameCount++;
        return bytes.IsEmpty ? null : Encoding.UTF8.GetString(bytes);
    }

    // Comments starting with a control byte are tagged values, not text: they are returned in raw.
    private string? NextComment(out byte[]? raw)
    {
        raw = null;
        if (returnTypeDepth > 0 || comments.IsAtEnd)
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
        int returnStart = reader.Position;
        returnTypeDepth++;
        var returnType = ReadLocatedType(special);
        returnTypeDepth--;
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
                var type = ReadLocatedType(special);
                ArgLocation? location = special ? ReadArgLocation() : null;
                args[i] = new FunctionArg(name, type) { Comment = comment, RawComment = rawComment, Location = location, Flags = argFlags };
            }
        }
        // The return type's names follow the arguments' names: read it again for them.
        int end = reader.Position;
        reader.Position = returnStart;
        returnType = ReadLocatedType(special);
        reader.Position = end;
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

    // A type followed by an argument location: struct, union and enum references in it take no SDACL
    // block, as the location's first byte may look like one (V:np_u-loc `C1 42`, the pair xmm1:xmm0).
    private TilType ReadLocatedType(bool located)
    {
        if (!located)
            return ReadType();
        locationDepth++;
        try
        {
            return ReadType();
        }
        finally
        {
            locationDepth--;
        }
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

    // Short forms: 0x80 stack, 0x01-0x7F register + 1, 0x81-0xFE + byte: pair of (low + 1) and (high + 1).
    private ArgLocation ReadArgLocation()
    {
        byte t = reader.ReadByte();
        if (t == 0xFF)
            return ReadLongArgLocation();
        if (t == 0x80)
            return new ArgLocation { Kind = ArgLocationKind.Stack };
        if (t < 0x80)
            return ArgLocation.FromRegister(t - 1);
        byte high = reader.ReadByte();
        return ArgLocation.FromRegisterPair((t & 0x7F) - 1, high - 1);
    }

    // After 0xFF: a byte 0x20 + kind, or dt 0x80 + part count for a scattered location.
    private ArgLocation ReadLongArgLocation()
    {
        if ((reader.Peek() & 0x80) != 0)
        {
            int count = reader.ReadDt() - 0x80;
            var parts = new ArgLocationPart[count];
            for (int i = 0; i < count; i++)
            {
                var location = ReadArgLocation();
                int offset = reader.ReadDt();
                parts[i] = new ArgLocationPart(location, offset, (int)reader.ReadDe());
            }
            return new ArgLocation { Kind = ArgLocationKind.Scattered, Parts = parts, IsLongForm = true };
        }
        byte kind = reader.ReadByte();
        return (kind - 0x20) switch
        {
            (int)ArgLocationKind.Stack => new ArgLocation { Kind = ArgLocationKind.Stack, Offset = ReadDe64(), IsLongForm = true },
            (int)ArgLocationKind.Register => ArgLocation.FromRegister(reader.ReadDt(), reader.ReadDt()) with { IsLongForm = true },
            (int)ArgLocationKind.RegisterPair => ArgLocation.FromRegisterPair(reader.ReadDt(), reader.ReadDt()) with { IsLongForm = true },
            (int)ArgLocationKind.RegisterRelative => new ArgLocation
            {
                Kind = ArgLocationKind.RegisterRelative, Register = reader.ReadDt(), Offset = ReadDe64(), IsLongForm = true,
            },
            (int)ArgLocationKind.Static => new ArgLocation { Kind = ArgLocationKind.Static, Offset = ReadDe64(), IsLongForm = true },
            _ => throw new InvalidDataException($"argument location kind 0x{kind:X2} at {reader.Position - 1}"),
        };
    }

    // A 64-bit value as two de: low 32 bits, then high 32 bits.
    private long ReadDe64()
    {
        uint low = reader.ReadDe();
        return (long)((ulong)reader.ReadDe() << 32 | low);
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
        if (locationDepth == 0)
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
