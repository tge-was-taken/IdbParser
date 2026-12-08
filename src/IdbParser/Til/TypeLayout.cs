namespace IdbParser.Til;

/// <summary>Sizes and alignments of decoded types, with references resolved through the TIL.</summary>
public static class TypeLayout
{
    private const int MaxDepth = 64;

    /// <summary>Size in bytes, or -1 for functions, void and unresolved references.</summary>
    public static long GetSize(TilFile til, TilType type) => GetSize(til, type, 0);

    /// <summary>Alignment in bytes (at least 1).</summary>
    public static int GetAlignment(TilFile til, TilType type) => GetAlignment(til, type, 0);

    private static long GetSize(TilFile til, TilType type, int depth)
    {
        if (depth > MaxDepth)
            return -1;
        switch (type)
        {
            case BasicType basic:
                return GetBasicSize(til.Header, basic);
            case PointerType pointer:
                return GetPointerSize(til, pointer);
            case ArrayType array:
                long element = GetSize(til, array.Element, depth + 1);
                return element < 0 ? -1 : element * array.Count;
            case FunctionType:
                return -1;
            case EnumType e:
                return e.StorageSize != 0 ? e.StorageSize : GetDefaultEnumSize(til.Header);
            case BitfieldType bitfield:
                return bitfield.StorageSize;
            case ReferenceType reference:
                return til.TryResolve(reference, out var owner, out int index) ? GetSize(owner, owner.GetType(index), depth + 1) : -1;
            case UdtType udt:
                return GetUdtLayout(til, udt, depth).Size;
            default:
                return -1;
        }
    }

    private static int GetAlignment(TilFile til, TilType type, int depth)
    {
        if (depth > MaxDepth)
            return 1;
        switch (type)
        {
            case ArrayType array:
                return Math.Max(array.Alignment, GetAlignment(til, array.Element, depth + 1));
            case ReferenceType reference:
                return til.TryResolve(reference, out var owner, out int index) ? GetAlignment(owner, owner.GetType(index), depth + 1) : 1;
            case UdtType udt:
                return GetUdtLayout(til, udt, depth).Alignment;
            case FunctionType:
                return 1;
            default:
                long size = GetSize(til, type, depth + 1);
                return size <= 0 ? 1 : (int)Math.Min(size, 16);
        }
    }

    internal static int GetDefaultEnumSize(TilHeader header) => header.SizeEnum != 0 ? header.SizeEnum : 4;

    private static long GetBasicSize(TilHeader header, BasicType basic)
    {
        switch (basic.Kind)
        {
            case TypeKind.Void:
                return -1;
            case TypeKind.Integer when basic.IsInt:
                return header.SizeInt;
            case TypeKind.Bool when basic.Size == 0:
                return header.SizeBool;
            case TypeKind.Float when basic.IsLongDouble:
                return header.SizeLongDouble != 0 ? header.SizeLongDouble : 8;
            case TypeKind.Float when basic.IsSpecialFloat:
                return header.SizeLongDouble != 0 ? header.SizeLongDouble : 2;
            case TypeKind.Unknown when basic.Size == 0:
                return -1;
            default:
                return basic.Size;
        }
    }

    private static long GetPointerSize(TilFile til, PointerType pointer)
    {
        var header = til.Header;
        if (pointer.Modifier == PointerModifier.Ptr32)
            return 4;
        if (pointer.Modifier == PointerModifier.Ptr64)
            return 8;
        if (pointer.ExplicitSize != 0)
            return pointer.ExplicitSize;
        int size = pointer.Width == PointerWidth.Far ? header.FarPointerSize : til.PointerSize;
        return size != 0 ? size : header.SizeInt;
    }

    internal readonly record struct UdtLayout(long Size, int Alignment, long[] BitOffsets);

    /// <summary>Member bit offsets, total size and alignment of a struct or union.</summary>
    internal static UdtLayout GetUdtLayout(TilFile til, UdtType udt, int depth = 0)
    {
        var header = til.Header;
        int pack = (udt.Attributes & UdtType.UdtUnaligned) != 0 ? 1 : udt.Pack != 0 ? udt.Pack : header.DefaultAlign;
        bool gnu = til.Compiler == CompilerId.Gnu;
        var offsets = new long[udt.Members.Length];
        long bit = 0;
        long end = 0;
        int maxAlign = 1;
        int unitSize = 0;
        long unitStart = 0;
        for (int i = 0; i < udt.Members.Length; i++)
        {
            var member = udt.Members[i];
            if (member.FixedOffset >= 0)
            {
                offsets[i] = member.FixedOffset;
                long memberSize = member.Type is BitfieldType fixedBits ? fixedBits.Width : Math.Max(GetSize(til, member.Type, depth + 1), 0) * 8;
                end = Math.Max(end, member.FixedOffset + memberSize);
                maxAlign = Math.Max(maxAlign, LimitAlign(GetAlignment(til, member.Type, depth + 1), member.Alignment, pack));
                continue;
            }

            if (udt.IsUnion)
            {
                offsets[i] = 0;
                long size = member.Type is BitfieldType unionBits ? unionBits.StorageSize : GetSize(til, member.Type, depth + 1);
                end = Math.Max(end, Math.Max(size, 0) * 8);
                maxAlign = Math.Max(maxAlign, LimitAlign(GetAlignment(til, member.Type, depth + 1), member.Alignment, pack));
                continue;
            }

            if (member.Type is BitfieldType bitfield)
            {
                int unitBits = bitfield.StorageSize * 8;
                int align = LimitAlign(bitfield.StorageSize, 0, pack);
                if (gnu)
                {
                    // A field may start anywhere that keeps it inside one aligned storage unit.
                    if (bitfield.Width == 0 || bit / unitBits != (bit + bitfield.Width - 1) / unitBits)
                        bit = AlignUp(bit, unitBits);
                }
                else if (unitSize != bitfield.StorageSize || bit + bitfield.Width > unitStart + unitBits || bitfield.Width == 0)
                {
                    bit = AlignUp(end, align * 8L);
                    unitStart = bit;
                    unitSize = bitfield.StorageSize;
                    end = unitStart + unitBits;
                }
                offsets[i] = bit;
                bit += bitfield.Width;
                end = Math.Max(end, gnu ? bit : end);
                maxAlign = Math.Max(maxAlign, align);
                continue;
            }

            unitSize = 0;
            int memberAlign = LimitAlign(GetAlignment(til, member.Type, depth + 1), member.Alignment, pack);
            long start = AlignUp(Math.Max(bit, end), memberAlign * 8L);
            offsets[i] = start;
            long bytes = Math.Max(GetSize(til, member.Type, depth + 1), 0);
            bit = end = start + bytes * 8;
            maxAlign = Math.Max(maxAlign, memberAlign);
        }
        if (udt.Alignment > maxAlign)
            maxAlign = udt.Alignment;
        long total = (end + 7) / 8;
        if (udt.FixedSize >= 0)
            total = udt.FixedSize;
        else if (udt.Members.Length > 0)
            total = AlignUp(total, maxAlign);
        return new UdtLayout(total, maxAlign, offsets);
    }

    private static int LimitAlign(int natural, int declared, int pack)
    {
        int align = natural;
        if (pack > 0 && align > pack)
            align = pack;
        if (declared > align)
            align = declared;
        return Math.Max(align, 1);
    }

    private static long AlignUp(long value, long align) => align <= 1 ? value : (value + align - 1) / align * align;
}
