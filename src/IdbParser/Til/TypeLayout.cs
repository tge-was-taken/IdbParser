namespace IdbParser.Til;

/// <summary>Sizes and alignments of decoded types, with references resolved through the TIL.</summary>
public static class TypeLayout
{
    private const int MaxDepth = 64;

    /// <summary>Size in bytes, or -1 for functions, void and unresolved references.</summary>
    public static long GetSize(TilFile til, TilType type) => GetLayout(til, type, 0).Size;

    /// <summary>Size of the type at <paramref name="index"/> in <see cref="TilFile.Types"/>; the layout is cached, the decoded type is not.</summary>
    public static long GetSize(TilFile til, int index) => GetReferencedLayout(til, index, 0).Size;

    /// <summary>Alignment in bytes (at least 1).</summary>
    public static int GetAlignment(TilFile til, TilType type) => GetLayout(til, type, 0).Alignment;

    /// <summary>Bit offset of each member of <paramref name="udt"/>, in member order (0 for every union member).</summary>
    /// <exception cref="InvalidDataException">A referenced type does not decode.</exception>
    public static long[] GetMemberBitOffsets(TilFile til, UdtType udt) => GetUdtLayout(til, udt).BitOffsets;

    internal struct CachedLayout
    {
        public bool IsSet;
        public Layout Value;
    }

    internal readonly record struct Layout(long Size, int Alignment)
    {
        public static readonly Layout Unknown = new(-1, 1);

        public static Layout FromSize(long size) => new(size, size <= 0 ? 1 : (int)Math.Min(size, 16));
    }

    private static Layout GetLayout(TilFile til, TilType type, int depth)
    {
        if (depth > MaxDepth)
            return Layout.Unknown;
        switch (type)
        {
            case BasicType basic:
                return Layout.FromSize(GetBasicSize(til, basic));
            case PointerType pointer:
                return Layout.FromSize(GetPointerSize(til, pointer));
            case ArrayType array:
                var element = GetLayout(til, array.Element, depth + 1);
                return new Layout(element.Size < 0 ? -1 : element.Size * array.Count, Math.Max(array.Alignment, element.Alignment));
            case FunctionType:
                return Layout.Unknown;
            case EnumType e:
                return Layout.FromSize(e.StorageSize != 0 ? e.StorageSize : GetDefaultEnumSize(til.Header));
            case BitfieldType bitfield:
                return Layout.FromSize(bitfield.StorageSize);
            case ReferenceType reference:
                return til.TryResolve(reference, out var owner, out int index) ? GetReferencedLayout(owner, index, depth) : Layout.Unknown;
            case UdtType udt:
                var layout = GetUdtLayout(til, udt, depth);
                return new Layout(layout.Size, layout.Alignment);
            default:
                return Layout.Unknown;
        }
    }

    // Named types are laid out once per TIL. Concurrent readers may both compute it; the results are equal.
    private static Layout GetReferencedLayout(TilFile owner, int index, int depth)
    {
        ref var slot = ref owner.GetLayoutSlot(index);
        if (Volatile.Read(ref slot.IsSet))
            return slot.Value;
        var type = owner.PeekType(index);
        var layout = GetLayout(owner, type, depth + 1);
        // IDA aligns the struct named __n128 to 16 whatever its type bits declare.
        if (type is UdtType && layout.Alignment < 16 && owner.Types.GetName(index).SequenceEqual("__n128"u8))
            layout = layout with { Alignment = 16 };
        slot.Value = layout;
        Volatile.Write(ref slot.IsSet, true);
        return layout;
    }

    internal static int GetDefaultEnumSize(TilHeader header) => header.SizeEnum != 0 ? header.SizeEnum : 4;

    private static long GetBasicSize(TilFile til, BasicType basic)
    {
        var header = til.Header;
        switch (basic.Kind)
        {
            case TypeKind.Void:
                return -1;
            case TypeKind.Integer when basic.IsInt:
                return header.SizeInt;
            case TypeKind.Bool when basic.Size == 0:
                return header.SizeBool;
            case TypeKind.Float when basic.IsLongDouble:
                return til.LongDoubleSize != 0 ? til.LongDoubleSize : 8; // spec TIL "Sizes and compiler"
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
                var fixedLayout = GetLayout(til, member.Type, depth + 1);
                long memberSize = member.Type is BitfieldType fixedBits ? fixedBits.Width : Math.Max(fixedLayout.Size, 0) * 8;
                end = Math.Max(end, member.FixedOffset + memberSize);
                maxAlign = Math.Max(maxAlign, LimitAlign(fixedLayout.Alignment, member.Alignment, pack));
                continue;
            }

            if (udt.IsUnion)
            {
                offsets[i] = 0;
                var unionLayout = GetLayout(til, member.Type, depth + 1);
                long size = member.Type is BitfieldType unionBits ? unionBits.StorageSize : unionLayout.Size;
                end = Math.Max(end, Math.Max(size, 0) * 8);
                maxAlign = Math.Max(maxAlign, LimitAlign(unionLayout.Alignment, member.Alignment, pack));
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
            var memberLayout = GetLayout(til, member.Type, depth + 1);
            int memberAlign = LimitAlign(memberLayout.Alignment, member.Alignment, pack);
            long start = AlignUp(Math.Max(bit, end), memberAlign * 8L);
            offsets[i] = start;
            long bytes = Math.Max(memberLayout.Size, 0);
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
