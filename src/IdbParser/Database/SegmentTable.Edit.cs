using System.Text;
using IdbParser.Netnodes;

namespace IdbParser.Database;

/// <summary>
/// Segment attribute edits (spec: Segment edits). Each rewrites the '$ segs' record and, for name and
/// class, '$ segstrings', as IDA 9.3 does for the same call.
/// </summary>
public sealed partial class SegmentTable
{
    private const int SegmentRegisterCount = 16;

    /// <summary>
    /// Renames the segment at <paramref name="start"/>. IDA rewrites the string in place, so a name
    /// string another segment also uses is refused.
    /// </summary>
    public void SetName(ulong start, string name)
    {
        var segment = RequireSegment(start);
        if (segment.NameId == 0)
            throw new NotSupportedException($"segment 0x{start:X} has no name string to rewrite");
        foreach (var other in this)
        {
            if (other.Start != start && other.NameId == segment.NameId)
                throw new NotSupportedException($"segment 0x{other.Start:X} uses the same name string; IDA's result for a shared name was not observed");
        }
        var strings = LoadStrings();
        strings[(int)(segment.NameId - strings.First)] = Encoding.UTF8.GetBytes(name);
        SaveStrings(strings);
    }

    /// <summary>Sets the class of the segment at <paramref name="start"/>; a new string gets the next string id.</summary>
    public void SetClass(ulong start, string className)
    {
        var segment = RequireSegment(start);
        var strings = LoadStrings();
        byte[] text = Encoding.UTF8.GetBytes(className);
        int index = strings.Values.FindIndex(s => s.AsSpan().SequenceEqual(text));
        if (index < 0)
        {
            if (strings.Values.Exists(s => s.Length == 0))
                throw new NotSupportedException("'$ segstrings' has a freed slot; which one IDA reuses depends on its session");
            strings.Values.Add(text);
            index = strings.Values.Count - 1;
            SaveStrings(strings);
        }
        WriteSegment(segment with { ClassId = strings.First + (ulong)index });
    }

    /// <summary>Sets the permission bits (1 execute, 2 write, 4 read).</summary>
    public void SetPermissions(ulong start, uint permissions) =>
        WriteSegment(RequireSegment(start) with { Permissions = permissions });

    /// <summary>Sets the alignment code (segment.hpp saAbs and on).</summary>
    public void SetAlignment(ulong start, uint align) =>
        WriteSegment(RequireSegment(start) with { Align = align });

    /// <summary>Sets the combination code (segment.hpp scPriv and on).</summary>
    public void SetCombination(ulong start, uint combination) =>
        WriteSegment(RequireSegment(start) with { Combination = combination });

    /// <summary>Sets the background color; 0xFFFFFFFF is the default color.</summary>
    public void SetColor(ulong start, uint color) =>
        WriteSegment(RequireSegment(start) with { Color = color, HasColor = true });

    /// <summary>
    /// Sets the default value of segment register <paramref name="register"/> (0 to 15). The record
    /// stores value + 1, so 0 there means no value (BADSEL).
    /// </summary>
    public void SetDefaultRegister(ulong start, int register, ulong value)
    {
        if (register is < 0 or >= SegmentRegisterCount)
            throw new ArgumentOutOfRangeException(nameof(register));
        var segment = RequireSegment(start);
        if (register >= segment.DefaultRegisterCount)
            throw new NotSupportedException($"segment 0x{start:X} stores {segment.DefaultRegisterCount} register values");
        var registers = segment.DefaultRegisters;
        registers[register] = value + 1;
        WriteSegment(segment with { DefaultRegisters = registers });
    }

    private Segment RequireSegment(ulong start)
    {
        if (segs.IsDefault || !segs.TryGetSupval(start, out var raw) || !TryParse(raw, store.WordSize, out var segment))
            throw new InvalidOperationException($"no segment starts at 0x{start:X}");
        if (segment.DecodedLength != raw.Length)
            throw new NotSupportedException($"segment record 0x{start:X} has bytes after its fields");
        return segment;
    }

    private void WriteSegment(in Segment segment)
    {
        Span<byte> buffer = stackalloc byte[RecordWriter.GetMaxSegmentLength(store.WordSize)];
        int length = RecordWriter.WriteSegment(segment, store.WordSize, buffer);
        segs.SetSupval(segment.Start, buffer[..length]);
    }

    private sealed record SegmentStrings(uint First, List<byte[]> Values)
    {
        public byte[] this[int index]
        {
            set => Values[index] = value;
        }
    }

    // All ids in one S 0 record is the form every sample uses; others are refused.
    private SegmentStrings LoadStrings()
    {
        if (strings.IsDefault)
            throw new NotSupportedException("the database has no '$ segstrings' node");
        int records = 0;
        foreach (var _ in strings.EnumerateTag(NetnodeTag.Sup))
            records++;
        if (records != 1 || !strings.TryGetSupval(0, out var value))
            throw new NotSupportedException("'$ segstrings' is not one S 0 record");
        var reader = new PackedReader(value);
        uint first = reader.ReadDd();
        uint end = reader.ReadDd();
        var values = new List<byte[]>();
        for (uint id = first; id < end; id++)
        {
            int length = (int)reader.ReadDd();
            values.Add(reader.ReadBytes(length).ToArray());
        }
        if (!reader.IsAtEnd)
            throw new NotSupportedException("'$ segstrings' S 0 has bytes after its strings");
        return new SegmentStrings(first, values);
    }

    private void SaveStrings(SegmentStrings strings)
    {
        int size = 2 * PackedWriter.MaxDdLength;
        foreach (var value in strings.Values)
            size += PackedWriter.MaxDdLength + value.Length;
        var buffer = new byte[size];
        var w = new PackedWriter(buffer);
        w.WriteDd(strings.First);
        w.WriteDd(strings.First + (uint)strings.Values.Count);
        foreach (var value in strings.Values)
        {
            w.WriteDd((uint)value.Length);
            w.WriteBytes(value);
        }
        this.strings.SetSupval(0, buffer.AsSpan(0, w.Position));
    }
}
