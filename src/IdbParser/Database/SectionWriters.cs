using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace IdbParser.Database;

/// <summary>
/// Streams an ID1 section (spec: ID1): the header page, then the flag words of each range at its
/// offset. The page count and range count come from the ranges.
/// </summary>
public sealed class Id1Writer
{
    public const int PageSize = 0x2000;

    private const int VaStarRangesOffset = 0x14;
    private const int VaRangesOffset = 8;

    private readonly IBufferWriter<byte> output;
    private readonly FlagRange[] ranges;
    private readonly long length;
    private long position;
    private int next;
    private long remaining;

    /// <summary>
    /// <paramref name="header"/> supplies the magic and, for VA*, the version and the u32 at 0x0C.
    /// Range offsets are section offsets of the flags; VA* stores them back to back from 0x2000.
    /// </summary>
    public Id1Writer(IBufferWriter<byte> output, int wordSize, in Id1Header header, ReadOnlySpan<FlagRange> ranges)
    {
        this.output = output;
        this.ranges = ranges.ToArray();
        Array.Sort(this.ranges, static (a, b) => a.Offset.CompareTo(b.Offset));
        long dataEnd = PageSize;
        foreach (var r in this.ranges)
            dataEnd = Math.Max(dataEnd, r.Offset + (long)(r.End - r.Start) * 4);
        long pages = (dataEnd + PageSize - 1) / PageSize;
        length = pages * PageSize;

        Span<byte> head = stackalloc byte[PageSize];
        head.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(head, header.Magic);
        if (header.IsVaStar)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(head[4..], header.Version);
            BinaryPrimitives.WriteUInt32LittleEndian(head[8..], (uint)this.ranges.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(head[0xC..], header.Unknown0C);
            BinaryPrimitives.WriteUInt32LittleEndian(head[0x10..], checked((uint)pages));
            int at = VaStarRangesOffset;
            foreach (var r in this.ranges)
            {
                WriteWord(head[at..], r.Start, wordSize);
                WriteWord(head[(at + wordSize)..], r.End, wordSize);
                at += 2 * wordSize;
            }
        }
        else
        {
            BinaryPrimitives.WriteUInt16LittleEndian(head[4..], checked((ushort)this.ranges.Length));
            BinaryPrimitives.WriteUInt16LittleEndian(head[6..], checked((ushort)pages));
            int at = VaRangesOffset;
            foreach (var r in this.ranges)
            {
                WriteWord(head[at..], r.Start, wordSize);
                WriteWord(head[(at + wordSize)..], r.End, wordSize);
                WriteWord(head[(at + 2 * wordSize)..], (ulong)r.Offset, wordSize);
                at += 3 * wordSize;
            }
        }
        BufferWriting.WriteBytes(output, head);
        position = PageSize;
    }

    /// <summary>Section length: the page count times 0x2000.</summary>
    public long Length => length;

    /// <summary>Appends flag words, range after range in offset order.</summary>
    public void WriteFlags(ReadOnlySpan<uint> flags)
    {
        while (!flags.IsEmpty)
        {
            if (remaining == 0)
            {
                if (next == ranges.Length)
                    throw new InvalidOperationException("more flag words than the ranges hold");
                var r = ranges[next++];
                BufferWriting.WriteZeros(output, r.Offset - position);
                position = r.Offset;
                remaining = (long)(r.End - r.Start);
                continue;
            }
            int n = (int)Math.Min(remaining, flags.Length);
            // Flag words are little-endian, like the span FlagTable.GetFlags returns.
            BufferWriting.WriteBytes(output, MemoryMarshal.AsBytes(flags[..n]));
            position += 4L * n;
            remaining -= n;
            flags = flags[n..];
        }
    }

    /// <summary>
    /// Writes <paramref name="tail"/> after the last flag word, then zeros to the end of the last
    /// page. Va* sections keep flag words past the last range there; VA* sections are zero.
    /// </summary>
    public void Finish(ReadOnlySpan<byte> tail)
    {
        if (remaining != 0 || next != ranges.Length)
            throw new InvalidOperationException("fewer flag words than the ranges hold");
        if (tail.Length > length - position)
            throw new ArgumentException("tail runs past the last page", nameof(tail));
        BufferWriting.WriteBytes(output, tail);
        BufferWriting.WriteZeros(output, length - position - tail.Length);
        position = length;
    }

    internal static void WriteWord(Span<byte> b, ulong value, int word)
    {
        if (word == 8)
            BinaryPrimitives.WriteUInt64LittleEndian(b, value);
        else
            BinaryPrimitives.WriteUInt32LittleEndian(b, checked((uint)value));
    }
}

/// <summary>
/// Streams a NAM section (spec: NAM): the header page, the sorted name addresses, zeros to the
/// page end. Count, non-empty flag and page count come from the address count.
/// </summary>
public sealed class NamWriter
{
    private readonly IBufferWriter<byte> output;
    private readonly int wordSize;
    private readonly long count;
    private readonly int pageSize;
    private readonly long length;
    private long written;

    /// <summary><paramref name="header"/> supplies the magic, version, the VA* u32 at 0x0C, the reserved field and the Va* page size.</summary>
    public NamWriter(IBufferWriter<byte> output, int wordSize, in NamHeader header, long count)
    {
        this.output = output;
        this.wordSize = wordSize;
        this.count = count;
        pageSize = checked((int)header.PageSize);
        long dataPages = (count * wordSize + pageSize - 1) / pageSize;
        ulong pages = (ulong)(1 + dataPages);
        length = (long)pages * pageSize;
        ulong stored = wordSize == 8 ? (ulong)count * 2 : (ulong)count;

        var head = new byte[pageSize];
        BinaryPrimitives.WriteUInt32LittleEndian(head, header.Magic);
        if (header.IsVaStar)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(head.AsSpan(4), header.Version);
            BinaryPrimitives.WriteUInt32LittleEndian(head.AsSpan(8), count > 0 ? 1u : 0u);
            BinaryPrimitives.WriteUInt32LittleEndian(head.AsSpan(0xC), header.Unknown0C);
            Id1Writer.WriteWord(head.AsSpan(0x10), pages, wordSize);
            BinaryPrimitives.WriteUInt32LittleEndian(head.AsSpan(0x10 + wordSize), header.Reserved);
            Id1Writer.WriteWord(head.AsSpan(0x14 + wordSize), stored, wordSize);
        }
        else
        {
            BinaryPrimitives.WriteUInt16LittleEndian(head.AsSpan(4), checked((ushort)header.Version));
            Id1Writer.WriteWord(head.AsSpan(6), pages, wordSize);
            BinaryPrimitives.WriteUInt16LittleEndian(head.AsSpan(6 + wordSize), checked((ushort)header.Reserved));
            Id1Writer.WriteWord(head.AsSpan(8 + wordSize), stored, wordSize);
            BinaryPrimitives.WriteUInt32LittleEndian(head.AsSpan(8 + 2 * wordSize), header.PageSize);
        }
        BufferWriting.WriteBytes(output, head);
    }

    public long Length => length;

    /// <summary>Appends addresses in ascending order.</summary>
    public void WriteAddresses(ReadOnlySpan<ulong> addresses)
    {
        if (written + addresses.Length > count)
            throw new InvalidOperationException("more addresses than the count");
        foreach (ulong a in addresses)
        {
            var d = output.GetSpan(wordSize);
            Id1Writer.WriteWord(d, a, wordSize);
            output.Advance(wordSize);
        }
        written += addresses.Length;
    }

    public void Finish()
    {
        if (written != count)
            throw new InvalidOperationException($"wrote {written} of {count} addresses");
        BufferWriting.WriteZeros(output, length - pageSize - count * wordSize);
    }
}

/// <summary>
/// Streams an ID2 section (spec: ID2): magic, the two range lists, entries in address order,
/// then the delta that takes the running address to all ones.
/// </summary>
public sealed class Id2Writer
{
    private static ReadOnlySpan<byte> Magic => [(byte)'I', (byte)'D', (byte)'A', (byte)'S', 0x1D, 0xA5, 0x55, 0x55, 0x00];

    private readonly IBufferWriter<byte> output;
    private readonly int wordSize;
    private ulong address;

    public Id2Writer(IBufferWriter<byte> output, int wordSize, ReadOnlySpan<AddressRange> firstRanges, ReadOnlySpan<AddressRange> secondRanges)
    {
        this.output = output;
        this.wordSize = wordSize;
        BufferWriting.WriteBytes(output, Magic);
        WriteRanges(firstRanges);
        WriteRanges(secondRanges);
    }

    public void Add(in SparseFlags entry)
    {
        output.Advance(RecordWriter.WriteSparseFlags(entry, address, wordSize, output.GetSpan(RecordWriter.GetMaxSparseFlagsLength(wordSize))));
        address = entry.Start;
    }

    /// <summary>Copies an entry of the existing ID2 section in as read, for a section kept byte for byte.</summary>
    public void AddRaw(ReadOnlySpan<byte> raw)
    {
        BufferWriting.WriteBytes(output, raw);
    }

    /// <summary>Address the next entry added is encoded against.</summary>
    public ulong Address => address;

    public void Finish()
    {
        ulong mask = wordSize == 8 ? ulong.MaxValue : uint.MaxValue;
        var w = new PackedWriter(output.GetSpan(PackedWriter.MaxDqLength));
        w.WriteEa((mask - address) & mask, wordSize);
        output.Advance(w.Position);
    }

    private void WriteRanges(ReadOnlySpan<AddressRange> ranges)
    {
        int max = PackedWriter.MaxDdLength + 2 * PackedWriter.GetEaMaxLength(wordSize);
        var w = new PackedWriter(output.GetSpan(PackedWriter.MaxDdLength));
        w.WriteDd((uint)ranges.Length);
        output.Advance(w.Position);
        ulong running = 0;
        foreach (var r in ranges)
        {
            w = new PackedWriter(output.GetSpan(max));
            w.WriteEa(r.Start - running, wordSize);
            w.WriteEa(r.End - r.Start, wordSize);
            output.Advance(w.Position);
            running = r.End;
        }
    }
}
