using System.Text;
using IdbParser.Netnodes;

namespace IdbParser.Database;

/// <summary>
/// Segment create, delete, move and bitness edits (spec: Segment edits). Each writes what IDA 9.3
/// stores for the same call and refuses ranges holding data IDA deletes or moves with them.
/// </summary>
public sealed partial class SegmentTable
{
    private const string RegisterRangesName = "$ srareas";
    private const uint AutoRegisterTag = 3; // SR_auto (sdk segregs.hpp)
    private const int X86DataRegister = 3;
    private const uint RelocatableByteAlign = 1;
    private const uint PublicCombination = 2;
    private const ulong AlignAltval = 0x11;
    private const uint AlignDataType = 0xB;
    private const NetnodeTag FirstRegisterTag = (NetnodeTag)'a';

    /// <summary>Moves the end of the segment at <paramref name="start"/>. A shrink undefines the items over the cut.</summary>
    public void SetEnd(ulong start, ulong end)
    {
        var segment = RequireStructuralEdit(start);
        if (end <= start)
            throw new ArgumentOutOfRangeException(nameof(end));
        if (end == segment.End)
            return;
        var ranges = GetRegisterRanges(segment);
        if (end < segment.End)
            RemoveRange(end, segment.End);
        else
            GrowRange(segment.End, end);
        WriteSegment(segment with { End = end });
        WriteRegisterRanges(ranges, segment.Start, start, end);
    }

    /// <summary>
    /// Moves the start of the segment at <paramref name="start"/> to <paramref name="newStart"/>; the
    /// record and its register ranges are keyed by the new start.
    /// </summary>
    public void SetStart(ulong start, ulong newStart)
    {
        var segment = RequireStructuralEdit(start);
        if (newStart >= segment.End)
            throw new ArgumentOutOfRangeException(nameof(newStart));
        if (newStart == start)
            return;
        var ranges = GetRegisterRanges(segment);
        if (newStart > start)
            RemoveRange(start, newStart);
        else
            GrowRange(newStart, start);
        segs.DeleteSupval(start);
        WriteSegment(segment with { Start = newStart });
        WriteRegisterRanges(ranges, start, newStart, segment.End);
    }

    /// <summary>Sets the addressing mode (0 16-bit, 1 32-bit, 2 64-bit); IDA undefines every item of the segment.</summary>
    public void SetBitness(ulong start, uint bitness)
    {
        if (bitness > 2)
            throw new ArgumentOutOfRangeException(nameof(bitness));
        var segment = RequireStructuralEdit(start);
        if (bitness == segment.Bitness)
            return;
        RemoveRange(segment.Start, segment.End);
        WriteSegment(segment with { Bitness = bitness });
    }

    /// <summary>
    /// Deletes the segment at <paramref name="start"/>. Its items become unexplored, the flag words stay,
    /// and name and class strings no other segment uses are freed.
    /// </summary>
    public void Delete(ulong start)
    {
        var segment = RequireStructuralEdit(start);
        var ranges = GetRegisterRanges(segment);
        var strings = LoadStrings();
        RemoveRange(segment.Start, segment.End);
        segs.DeleteSupval(start);
        var registers = GetRegisterNode();
        foreach (var range in ranges)
            registers.DeleteSupval(range.Start, range.Tag);
        FreeString(strings, segment.NameId);
        FreeString(strings, segment.ClassId);
        while (strings.Values.Count > 0 && strings.Values[^1].Length == 0)
            strings.Values.RemoveAt(strings.Values.Count - 1);
        SaveStrings(strings);
    }

    /// <summary>
    /// Adds the segment [<paramref name="start"/>, <paramref name="end"/>) as IDA's add_segm with
    /// paragraph 0 does on metapc: selector 0, byte alignment, public combination, the type from the
    /// class, zero flag words, ds set to the selector. A null <paramref name="bitness"/> takes IDA's
    /// default: 32-bit in a 32 or 64-bit database, else 16-bit.
    /// </summary>
    public void Add(ulong start, ulong end, string name, string className, uint permissions, uint? bitness = null)
    {
        var owner = RequireOwner();
        uint bits = bitness ?? (owner.Info.AppBitness >= 32 ? 1u : 0u);
        if (end <= start)
            throw new ArgumentOutOfRangeException(nameof(end));
        if (bits > 2)
            throw new ArgumentOutOfRangeException(nameof(bitness));
        if (name.Length == 0 || className.Length == 0)
            throw new ArgumentException("name and class must not be empty");
        if (owner.Info.Processor != "metapc")
            throw new NotSupportedException($"processor {owner.Info.Processor}: the default segment registers of a new segment were observed on metapc only");
        uint type = GetSegmentType(className);
        if (segs.IsDefault)
            throw new NotSupportedException("the database has no '$ segs' node");
        foreach (var other in this)
        {
            if (other.Start < end && start < other.End)
                throw new InvalidOperationException($"0x{start:X}-0x{end:X} overlaps the segment at 0x{other.Start:X}");
        }
        var flags = owner.Flags;
        if (flags.OverlapsId1(start, end) || flags.OverlapsId2(start, end))
            throw new NotSupportedException($"0x{start:X}-0x{end:X} already has flags; IDA's result there was not observed");
        var strings = LoadStrings();
        if (strings.Values.Exists(s => s.Length == 0))
            throw new NotSupportedException("'$ segstrings' has a freed slot; which one IDA reuses depends on its session");
        var tags = GetRegisterTags();
        if (!flags.Id1Header.IsVaStar)
            throw new NotSupportedException("ID1 ranges are only added in the VA* form");

        DatabaseInfo.IncludeRange(store, start, end);
        flags.AddId1Range(start, end);
        ulong nameId = GetOrAddString(strings, name);
        ulong classId = GetOrAddString(strings, className);
        SaveStrings(strings);
        var registers = new SegmentRegisters();
        registers[X86DataRegister] = 1;
        var segment = new Segment(start, end, nameId, classId, 0, 0, RelocatableByteAlign, PublicCombination, permissions, bits, type, 0, uint.MaxValue)
        {
            DefaultRegisters = registers,
            DefaultRegisterCount = SegmentRegisterCount,
            HasColor = true,
        };
        WriteSegment(segment);
        var node = GetRegisterNode();
        foreach (var tag in tags)
            WriteRegisterRange(node, new RegisterRange(tag, start, end, registers[tag - FirstRegisterTag], AutoRegisterTag));
    }

    // Types add_segm derives from the class (sdk segment.hpp; XTRN and CONST observed). STACK
    // segments also lose their name and get the stack combination, which is not reproduced.
    private static uint GetSegmentType(string className) => className switch
    {
        "CODE" => 2,
        "DATA" or "CONST" => 3,
        "BSS" => 9,
        "XTRN" => 1,
        "STACK" => throw new NotSupportedException("STACK segments: IDA drops the name and changes the combination; not supported"),
        _ => 0,
    };

    private IdbFile RequireOwner() =>
        owner ?? throw new NotSupportedException("segment structure edits need a database opened with IdbFile");

    // A segment with ID2 flags also has its ID2 range lists rewritten by IDA, which is not reproduced.
    private Segment RequireStructuralEdit(ulong start)
    {
        var segment = RequireSegment(start);
        if (RequireOwner().Flags.OverlapsId2(segment.Start, segment.End))
            throw new NotSupportedException($"segment 0x{start:X} has ID2 flags; IDA also rewrites the ID2 range lists");
        return segment;
    }

    // Checks [start, end) before anything changes, then undefines the items over it.
    private void RemoveRange(ulong start, ulong end)
    {
        var owner = RequireOwner();
        foreach (var chunk in owner.Functions)
        {
            if (chunk.Start < end && start < chunk.End)
                throw new NotSupportedException($"function chunk 0x{chunk.Start:X}-0x{chunk.End:X} is in 0x{start:X}-0x{end:X}; IDA deletes or truncates it");
        }
        foreach (var entry in owner.EntryPoints)
        {
            if (entry.Address >= start && entry.Address < end)
                throw new NotSupportedException($"entry point 0x{entry.Address:X} is in 0x{start:X}-0x{end:X}");
        }
        CheckNoAddressRecords(owner, start, end);
        owner.Items.UndefineForSegment(start, end);
    }

    // IDA deletes names, comments, xrefs and other address records in a range that leaves its
    // segment; only the A 0x11 record of align items (deleted with the item) is handled.
    private void CheckNoAddressRecords(IdbFile owner, ulong start, ulong end)
    {
        int word = store.WordSize;
        ulong delta = owner.Info.NetDelta;
        Span<byte> from = stackalloc byte[1 + word];
        Span<byte> to = stackalloc byte[1 + word];
        NetnodeKey.WriteNode(from, start + delta, word);
        NetnodeKey.WriteNode(to, end + delta, word);
        var flags = owner.Flags;
        foreach (var record in store.Tree.EnumerateRange(from, to))
        {
            if (!NetnodeKey.TryParse(record.Key, word, out ulong node, out var tag, out var rest))
                continue;
            ulong ea = node - delta;
            uint f = flags.GetFlags(ea);
            bool align = ByteFlags.IsData(f) && f >> 28 == AlignDataType;
            if (align && tag == NetnodeTag.Alt && rest.Length == word && NetnodeKey.ReadWord(rest, word) == AlignAltval)
                continue;
            throw new NotSupportedException($"0x{ea:X} has '{(char)tag}' records (name, comment, xref or other data) that IDA deletes with the range");
        }
    }

    // The grown range must not touch another segment and must be all ID1 or have no flags yet.
    private void GrowRange(ulong start, ulong end)
    {
        foreach (var other in this)
        {
            if (other.Start < end && start < other.End)
                throw new InvalidOperationException($"0x{start:X}-0x{end:X} overlaps the segment at 0x{other.Start:X}");
        }
        var owner = RequireOwner();
        var flags = owner.Flags;
        if (flags.OverlapsId2(start, end))
            throw new NotSupportedException($"0x{start:X}-0x{end:X} has ID2 flags");
        bool inId1 = flags.IsInId1(start) && flags.IsInId1(end - 1) && !HasId1Gap(flags, start, end);
        if (!inId1 && flags.OverlapsId1(start, end))
            throw new NotSupportedException($"0x{start:X}-0x{end:X} is partly in ID1; IDA's result was not observed");
        if (!inId1 && !flags.Id1Header.IsVaStar)
            throw new NotSupportedException("ID1 ranges are only added in the VA* form");
        DatabaseInfo.IncludeRange(store, start, end);
        if (!inId1)
            flags.AddId1Range(start, end);
    }

    private static bool HasId1Gap(FlagTable flags, ulong start, ulong end)
    {
        foreach (var r in flags.Ranges)
        {
            if (r.Start <= start && end <= r.End)
                return false;
        }
        return true;
    }

    private readonly record struct RegisterRange(NetnodeTag Tag, ulong Start, ulong End, ulong Value, uint RangeTag);

    private Netnode GetRegisterNode() =>
        store.TryGetNode(RegisterRangesName, out var node) ? node : throw new NotSupportedException("the database has no '$ srareas' node");

    // Tags of the segment register range lists ('a' for register 0 and on).
    private List<NetnodeTag> GetRegisterTags()
    {
        var tags = new List<NetnodeTag>();
        foreach (var record in GetRegisterNode().EnumerateAll())
        {
            if (record.HasIndex && IsRegisterTag(record.Tag) && !tags.Contains(record.Tag))
                tags.Add(record.Tag);
        }
        if (tags.Count == 0)
            throw new NotSupportedException("'$ srareas' has no register ranges");
        tags.Sort();
        return tags;
    }

    private static bool IsRegisterTag(NetnodeTag tag) =>
        tag >= FirstRegisterTag && tag < FirstRegisterTag + SegmentRegisterCount;

    // The one range per register that covers the segment; several ranges in one segment are refused.
    private List<RegisterRange> GetRegisterRanges(in Segment segment)
    {
        var result = new List<RegisterRange>();
        foreach (var record in GetRegisterNode().EnumerateAll())
        {
            if (!record.HasIndex || !IsRegisterTag(record.Tag) || record.Index < segment.Start || record.Index >= segment.End)
                continue;
            var reader = new PackedReader(record.Value);
            ulong start = reader.ReadEa(store.WordSize);
            ulong size = reader.ReadEa(store.WordSize);
            ulong value = reader.ReadEa(store.WordSize);
            uint rangeTag = reader.ReadDd();
            if (!reader.IsAtEnd || start != record.Index)
                throw new NotSupportedException($"'$ srareas' record {(char)record.Tag} 0x{record.Index:X} is not in the known form");
            if (start != segment.Start || start + size != segment.End)
                throw new NotSupportedException($"segment 0x{segment.Start:X} has several '{(char)record.Tag}' register ranges; IDA's result was not observed");
            result.Add(new RegisterRange(record.Tag, start, start + size, value, rangeTag));
        }
        return result;
    }

    private void WriteRegisterRanges(List<RegisterRange> ranges, ulong oldStart, ulong start, ulong end)
    {
        var node = GetRegisterNode();
        foreach (var range in ranges)
        {
            if (oldStart != start)
                node.DeleteSupval(oldStart, range.Tag);
            WriteRegisterRange(node, range with { Start = start, End = end });
        }
    }

    private void WriteRegisterRange(Netnode node, in RegisterRange range)
    {
        Span<byte> buffer = stackalloc byte[3 * PackedWriter.GetEaMaxLength(store.WordSize) + PackedWriter.MaxDdLength];
        var w = new PackedWriter(buffer);
        w.WriteEa(range.Start, store.WordSize);
        w.WriteEa(range.End - range.Start, store.WordSize);
        w.WriteEa(range.Value, store.WordSize);
        w.WriteDd(range.RangeTag);
        node.SetSupval(range.Start, buffer[..w.Position], range.Tag);
    }

    private ulong GetOrAddString(SegmentStrings strings, string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        int index = strings.Values.FindIndex(s => s.AsSpan().SequenceEqual(bytes));
        if (index < 0)
        {
            strings.Values.Add(bytes);
            index = strings.Values.Count - 1;
        }
        return strings.First + (ulong)index;
    }

    // A string no remaining segment uses becomes empty; trailing empty strings are then dropped.
    private void FreeString(SegmentStrings strings, ulong id)
    {
        if (id < strings.First || id >= strings.First + (ulong)strings.Values.Count)
            return;
        foreach (var other in this)
        {
            if (other.NameId == id || other.ClassId == id)
                return;
        }
        strings[(int)(id - strings.First)] = [];
    }
}
