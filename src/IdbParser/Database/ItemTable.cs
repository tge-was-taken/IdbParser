using System.Buffers.Binary;
using IdbParser.Netnodes;

namespace IdbParser.Database;

/// <summary>Data item types that <see cref="ItemTable.CreateData"/> makes (the ID1 data type nibble).</summary>
public enum DataType : uint
{
    Byte = 0,
    Word = 1,
    Dword = 2,
    Qword = 3,
    Tbyte = 4,
    Oword = 7,
    Float = 8,
    Double = 9,
}

/// <summary>Operand type nibble of a flag word (spec: Flag word).</summary>
public enum OperandType : uint
{
    Void = 0,
    Hex = 1,
    Decimal = 2,
    Char = 3,
    Segment = 4,
    Offset = 5,
    Binary = 6,
    Octal = 7,
    Enum = 8,
    Forced = 9,
    StructOffset = 0xA,
    StackVariable = 0xB,
    Float = 0xC,
    Custom = 0xD,
}

/// <summary>
/// Item edits in ID1 (spec: Item edits): undefine, create data, set operand types. Each stores what
/// IDA 9.3 stores for the same call. An edit whose items carry records IDA would also change (xrefs,
/// reference info, struct or string types, function data) throws and changes nothing.
/// </summary>
public sealed class ItemTable
{
    // Operand types 2 and up (one nibble each, from bit 0) of a head: dd at S 37.
    internal const ulong ExtraOperandTypesIndex = 0x25;
    private const int ExtraOperandCount = 6;
    private const uint TailValueMask = 0xFFF00000;
    private const int TailValueShift = 20;
    private const ulong MaxItemSize = 0x1000;
    private const uint AlignType = 0xB;
    private const ulong AlignAltval = 0x11;

    // Address node records that belong to the item and that IDA changes with it.
    private static readonly ulong[] ItemAltvals = [1, 3, 16, 17];
    private static readonly ulong[] ItemSupvals = [4, 5, 8, 9, 10, 11, 15, 16, 0x1C];

    private readonly NetnodeStore store;
    private readonly ulong netDelta;
    private readonly Func<FlagTable> getFlags;
    private readonly Func<FunctionTable> getFunctions;
    private readonly Func<SegmentTable> getSegments;

    internal ItemTable(NetnodeStore store, ulong netDelta, Func<FlagTable> getFlags, Func<FunctionTable> getFunctions, Func<SegmentTable> getSegments)
    {
        this.store = store;
        this.netDelta = netDelta;
        this.getFlags = getFlags;
        this.getFunctions = getFunctions;
        this.getSegments = getSegments;
    }

    /// <summary>Byte size of one element of <paramref name="type"/>.</summary>
    public static ulong GetElementSize(DataType type) => type switch
    {
        DataType.Byte => 1,
        DataType.Word => 2,
        DataType.Dword or DataType.Float => 4,
        DataType.Qword or DataType.Double => 8,
        DataType.Tbyte => 10,
        DataType.Oword => 16,
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };

    /// <summary>
    /// Item [head, end) holding <paramref name="ea"/> in ID1. An unexplored byte is an item of one byte.
    /// </summary>
    public (ulong Head, ulong End) GetItem(ulong ea)
    {
        var flags = getFlags();
        RequireId1(flags, ea);
        ulong head = ea;
        while (ByteFlags.IsTail(flags.GetFlags(head)) && flags.IsInId1(head - 1))
            head--;
        ulong end = ea + 1;
        while (flags.IsInId1(end) && ByteFlags.IsTail(flags.GetFlags(end)))
            end++;
        return (head, end);
    }

    /// <summary>
    /// Makes every item that overlaps [<paramref name="ea"/>, ea + <paramref name="count"/>)
    /// unexplored, whole items included, as IDA's del_items(DELIT_SIMPLE) does. Names and comments stay.
    /// </summary>
    public void Undefine(ulong ea, ulong count = 1)
    {
        var items = CollectItems(ea, count);
        Clear(items);
    }

    /// <summary>
    /// Makes [<paramref name="ea"/>, ea + <paramref name="size"/>) one data item of
    /// <paramref name="type"/> elements. The range must be unexplored: over existing items IDA keeps
    /// some of their tail words, which this does not reproduce.
    /// </summary>
    public void CreateData(ulong ea, ulong size, DataType type)
    {
        ulong element = GetElementSize(type);
        if (size == 0 || size % element != 0)
            throw new ArgumentException($"size 0x{size:X} is not a multiple of the {type} size", nameof(size));
        if (size > MaxItemSize)
            throw new ArgumentException($"items over 0x{MaxItemSize:X} bytes are not supported (tail offsets have 12 bits)", nameof(size));
        if (!getSegments().TryFind(ea, out var segment) || ea + size > segment.End)
            throw new InvalidOperationException($"0x{ea:X}-0x{ea + size:X} is not inside one segment");
        var flags = getFlags();
        for (ulong a = ea; a < ea + size; a++)
        {
            RequireId1(flags, a);
            if ((flags.GetFlags(a) & ByteFlags.ClassMask) != ByteFlags.ClassUnknown)
                throw new InvalidOperationException($"0x{a:X} is not unexplored; undefine the range first");
        }

        ulong end = ea + size;
        uint head = flags.GetFlags(ea) & ~(TailValueMask | ByteFlags.ClassMask | ByteFlags.FlowFromPrevious);
        flags.SetId1Flags(ea, head | ByteFlags.ClassData | ((uint)type << 28));
        var bytes = new uint[size];
        for (ulong a = ea; a < end; a++)
            bytes[a - ea] = flags.GetFlags(a) & (ByteFlags.ValueMask | ByteFlags.HasValue);
        var values = GetTailValues(ea, bytes, (int)element);
        for (ulong a = ea + 1; a < end; a++)
        {
            uint f = flags.GetFlags(a) & ~(TailValueMask | ByteFlags.ClassMask);
            flags.SetId1Flags(a, f | ByteFlags.ClassTail | (values[a - ea] << TailValueShift));
        }
    }

    /// <summary>
    /// Values IDA 9.3 stores in bits 20-31 of the tail words of an item at <paramref name="head"/> with
    /// byte values <paramref name="bytes"/> (index 0, the head, is unused). At an odd address: the
    /// distance back to the head. At an even one: the distance forward to the next element that
    /// differs from the one holding the address, or to the last element, or from inside the last
    /// element to the item end.
    /// </summary>
    public static uint[] GetTailValues(ulong head, ReadOnlySpan<uint> bytes, int elementSize)
    {
        int count = bytes.Length / elementSize;
        // stop[j]: index of the element a hop from element j lands on.
        var stop = new int[count];
        for (int j = count - 1; j >= 0; j--)
        {
            bool runs = j + 1 < count - 1
                && bytes.Slice((j + 1) * elementSize, elementSize).SequenceEqual(bytes.Slice(j * elementSize, elementSize));
            stop[j] = runs ? stop[j + 1] : j + 1;
        }
        var values = new uint[bytes.Length];
        for (int k = 1; k < bytes.Length; k++)
        {
            ulong ea = head + (ulong)k;
            values[k] = (ea & 1) != 0 ? (uint)k : (uint)(stop[k / elementSize] * elementSize - k);
        }
        return values;
    }

    /// <summary>
    /// Sets the display type of operand <paramref name="operand"/> (0 to 7) of the head at
    /// <paramref name="ea"/>. Only number and character forms; offsets, enums, struct offsets and
    /// stack variables need records this does not write and are refused, both as old and new type.
    /// </summary>
    public void SetOperandType(ulong ea, int operand, OperandType type)
    {
        if (operand is < 0 or >= 2 + ExtraOperandCount)
            throw new ArgumentOutOfRangeException(nameof(operand));
        if (!IsPlainNumber(type))
            throw new NotSupportedException($"operand type {type} needs records that are not written; only number and character forms are supported");
        var flags = getFlags();
        if (!flags.TryGetFlags(ea, out uint f) || !ByteFlags.IsHead(f))
            throw new InvalidOperationException($"0x{ea:X} is not an item head");
        var old = (OperandType)GetOperandType(ea, f, operand);
        if (!IsPlainNumber(old))
            throw new NotSupportedException($"operand {operand} at 0x{ea:X} is {old}; changing it needs records that are not updated");
        if (operand < 2)
        {
            int shift = 20 + 4 * operand;
            flags.UpdateFlags(ea, 0xFu << shift, (uint)type << shift);
            return;
        }
        var node = store.GetNode(ea + netDelta);
        uint types = ReadExtraTypes(node);
        int extraShift = 4 * (operand - 2);
        uint updated = (types & ~(0xFu << extraShift)) | ((uint)type << extraShift);
        if (updated == types)
            return;
        if (updated == 0)
        {
            node.DeleteSupval(ExtraOperandTypesIndex);
            return;
        }
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, updated);
        node.SetSupval(ExtraOperandTypesIndex, bytes);
    }

    private uint GetOperandType(ulong ea, uint flags, int operand) =>
        operand < 2
            ? (uint)ByteFlags.GetOperandType(flags, operand)
            : (ReadExtraTypes(store.GetNode(ea + netDelta)) >> (4 * (operand - 2))) & 0xF;

    private static uint ReadExtraTypes(Netnode node) =>
        node.TryGetSupval(ExtraOperandTypesIndex, out var extra) && extra.Length == 4
            ? BinaryPrimitives.ReadUInt32LittleEndian(extra)
            : 0;

    private static bool IsPlainNumber(OperandType type) => type is OperandType.Void or OperandType.Hex or OperandType.Decimal
        or OperandType.Char or OperandType.Binary or OperandType.Octal or OperandType.Float;

    private static void RequireId1(FlagTable flags, ulong ea)
    {
        if (!flags.IsInId1(ea))
            throw new NotSupportedException($"0x{ea:X} is outside the ID1 ranges; ID2 item edits are not supported");
    }

    // Items overlapping [ea, ea + count), each checked; throws before anything changes.
    private List<(ulong Head, ulong End)> CollectItems(ulong ea, ulong count, bool allowAlign = false)
    {
        if (count == 0)
            throw new ArgumentOutOfRangeException(nameof(count));
        var flags = getFlags();
        var items = new List<(ulong, ulong)>();
        ulong at = ea;
        while (at < ea + count)
        {
            var (head, end) = GetItem(at);
            uint f = flags.GetFlags(head);
            if (ByteFlags.IsHead(f))
            {
                CheckRemovable(head, f, allowAlign);
                items.Add((head, end));
            }
            else if (ByteFlags.IsTail(f))
            {
                throw new InvalidOperationException($"0x{head:X} is a tail without a head in ID1");
            }
            at = end;
        }
        return items;
    }

    private void CheckRemovable(ulong head, uint f, bool allowAlign)
    {
        if (ByteFlags.IsCode(f) && getFunctions().TryFindChunk(head, out var chunk))
            throw new InvalidOperationException($"0x{head:X} is code in the function chunk at 0x{chunk.Start:X}; IDA also updates its stack points or deletes the function");
        bool align = allowAlign && IsAlign(f);
        if (ByteFlags.IsData(f) && (f >> 28) is 5 or 6 or 0xB or 0xC or 0xD && !align)
            throw new NotSupportedException($"0x{head:X} is a string, struct, align or custom item whose type records are not updated");
        var node = store.GetNode(head + netDelta);
        for (int n = 0; n < 2 + ExtraOperandCount; n++)
        {
            var type = (OperandType)GetOperandType(head, f, n);
            if (!IsPlainNumber(type) && type != OperandType.Segment)
                throw new NotSupportedException($"operand {n} at 0x{head:X} is {type}; its records are not updated");
        }
        if (HasRecords(node, NetnodeTag.CodeXrefTo) || HasRecords(node, NetnodeTag.DataXrefTo))
            throw new NotSupportedException($"0x{head:X} has outgoing xrefs, which IDA deletes with the item; that is not supported");
        foreach (ulong index in ItemAltvals)
        {
            if (!(align && index == AlignAltval) && node.TryGetAltval(index, out _))
                throw new NotSupportedException($"0x{head:X} has item altval {index} that IDA changes with the item");
        }
        foreach (ulong index in ItemSupvals)
        {
            if (node.TryGetSupval(index, out _))
                throw new NotSupportedException($"0x{head:X} has item supval {index} that IDA changes with the item");
        }
    }

    private static bool HasRecords(Netnode node, NetnodeTag tag)
    {
        if (node.IsDefault)
            return false;
        foreach (var _ in node.EnumerateTag(tag))
            return true;
        return false;
    }

    private static bool IsAlign(uint f) => ByteFlags.IsData(f) && f >> 28 == AlignType;

    /// <summary>
    /// Undefines every item overlapping [start, end) as a segment edit does: like
    /// <see cref="Undefine"/>, and align items too, whose A 0x11 record IDA deletes with them.
    /// Throws before any change when an item cannot be undefined.
    /// </summary>
    internal void UndefineForSegment(ulong start, ulong end)
    {
        if (start < end)
            Clear(CollectItems(start, end - start, allowAlign: true));
    }

    // Class and bits 20-31 go to zero; value, comment, name and xref bits stay. The instruction after
    // the last undefined code item loses its flow bit. An align item also loses its A 0x11 record.
    private void Clear(List<(ulong Head, ulong End)> items)
    {
        var flags = getFlags();
        foreach (var (head, end) in items)
        {
            if (IsAlign(flags.GetFlags(head)))
            {
                var node = store.GetNode(head + netDelta);
                if (node.TryGetAltval(AlignAltval, out _))
                    node.DeleteAltval(AlignAltval);
            }
            bool code = ByteFlags.IsCode(flags.GetFlags(head));
            for (ulong a = head; a < end; a++)
                flags.SetId1Flags(a, flags.GetFlags(a) & ~(TailValueMask | ByteFlags.ClassMask));
            if (code && flags.IsInId1(end) && flags.TryGetFlags(end, out uint next) && ByteFlags.IsCode(next))
                flags.SetId1Flags(end, next & ~ByteFlags.FlowFromPrevious);
        }
    }
}
