using System.Buffers;
using System.Buffers.Binary;
using IdbParser.Database;
using IdbParser.Id0;

namespace IdbParser.Tests;

/// <summary>Page and section encoders reproduce the stored uncompressed bytes.</summary>
public class SectionEncoderTests
{
    public static IEnumerable<string> AllSamples() => Samples.All();

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task Id0SectionReencodes(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        using var compare = new SectionComparer(idb.GetSection(SectionKind.Id0)!);
        Id0Writer.WriteSection(idb.Id0, compare);
        await Assert.That(compare.GetResult()).IsNull();
    }

    // Canonical pages match the stored page after masking the gap, tail word and run fields
    // wherever IDA stored the records in descending entry order; record contents match everywhere.
    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task CanonicalPagesMatchMasked(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var (contentDiffs, descendingDiffs, descending, total) = CheckCanonicalPages(idb.Id0);
        await Assert.That(contentDiffs).IsEqualTo(0);
        await Assert.That(descendingDiffs).IsEqualTo(0);
        await Assert.That(descending).IsLessThanOrEqualTo(total);
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task Id1SectionReencodes(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.GetSection(SectionKind.Id1) is not Section id1)
            return;
        var flags = idb.Flags;
        using var compare = new SectionComparer(id1);
        var writer = new Id1Writer(compare, idb.Header.WordSize, flags.Id1Header, flags.Ranges);
        var ranges = flags.Ranges.ToArray();
        Array.Sort(ranges, static (a, b) => a.Offset.CompareTo(b.Offset));
        foreach (var range in ranges)
            writer.WriteFlags(flags.GetFlags(range));
        writer.Finish(flags.Id1Header.IsVaStar ? default : flags.Id1Tail);
        await Assert.That(compare.GetResult()).IsNull();
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task NamSectionReencodes(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.GetSection(SectionKind.Nam) is not Section nam)
            return;
        using var compare = new SectionComparer(nam);
        WriteNam(idb, compare);
        await Assert.That(compare.GetResult()).IsNull();
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task Id2SectionReencodes(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.GetSection(SectionKind.Id2) is not Section id2 || idb.Flags.Id2Layout is not Id2Layout layout)
            return;
        using var compare = new SectionComparer(id2);
        var writer = new Id2Writer(compare, idb.Header.WordSize, layout.FirstRanges, layout.SecondRanges);
        foreach (var entry in idb.Flags.SparseEntries)
            writer.Add(entry);
        writer.Finish();
        await Assert.That(compare.GetResult()).IsNull();
    }

    [Test]
    public async Task PageWriterPacksAndComputesRuns()
    {
        var page = new byte[0x2000];
        int[] runs = BuildLeaf(page);
        await Assert.That(string.Join(",", runs)).IsEqualTo("0,1,0,0");
        await Assert.That(BinaryPrimitives.ReadUInt16LittleEndian(page.AsSpan(4))).IsEqualTo((ushort)4);
    }

    private static int[] BuildLeaf(Span<byte> page)
    {
        var w = new PageWriter(page, BTreeVersion.V20, 0);
        w.TryAdd(0, 0, 0, "Na"u8, "1"u8);
        w.TryAdd(0, 1, 0, "b"u8, "2"u8);
        w.TryAdd(0, 1, 0, "c"u8, "3"u8);
        w.TryAdd(0, 1, 0, "d"u8, "4"u8);
        w.ComputeRuns();
        w.Finish(0, default);
        int[] runs = new int[4];
        for (int i = 0; i < 4; i++)
            runs[i] = BinaryPrimitives.ReadUInt16LittleEndian(page[(6 + i * 6 + 2)..]);
        return runs;
    }

    private static void WriteNam(IdbFile idb, IBufferWriter<byte> output)
    {
        var names = idb.Names;
        var writer = new NamWriter(output, idb.Header.WordSize, names.Header, names.Count);
        Span<ulong> batch = stackalloc ulong[512];
        int n = 0;
        foreach (ulong address in names.EnumerateAddresses())
        {
            batch[n++] = address;
            if (n == batch.Length)
            {
                writer.WriteAddresses(batch);
                n = 0;
            }
        }
        writer.WriteAddresses(batch[..n]);
        writer.Finish();
    }

    private static (int ContentDiffs, int DescendingDiffs, int Descending, int Total) CheckCanonicalPages(BTree tree)
    {
        var canonical = new byte[tree.PageSize];
        var stored = new byte[tree.PageSize];
        int contentDiffs = 0, descendingDiffs = 0, descending = 0, total = 0;
        foreach (var info in tree.EnumeratePages())
        {
            if (info.Kind is not (PageKind.Index or PageKind.Leaf))
                continue;
            total++;
            Id0Writer.WriteTreePage(tree, info.Number, canonical: true, canonical);
            var original = tree.GetPage(info.Number);
            var rebuilt = new Page(canonical, tree.Format, info.Number);
            if (!SameRecords(original, rebuilt))
                contentDiffs++;
            if (!IsDescending(original))
                continue;
            descending++;
            original.Data.CopyTo(stored);
            Mask(new Page(stored, tree.Format, info.Number), stored, tree.Format);
            Mask(rebuilt, canonical, tree.Format);
            if (!stored.AsSpan().SequenceEqual(canonical))
                descendingDiffs++;
        }
        return (contentDiffs, descendingDiffs, descending, total);
    }

    private static bool SameRecords(in Page a, in Page b)
    {
        if (a.Count != b.Count || a.Preceding != b.Preceding)
            return false;
        for (int i = 0; i < a.Count; i++)
        {
            if (a.IsLeaf ? a.GetIndent(i) != b.GetIndent(i) : a.GetChildOfSlot(i + 1) != b.GetChildOfSlot(i + 1))
                return false;
            if (!a.GetStoredKey(i).SequenceEqual(b.GetStoredKey(i)) || !a.GetValue(i).SequenceEqual(b.GetValue(i)))
                return false;
        }
        return true;
    }

    private static bool IsDescending(in Page page)
    {
        int end = page.Data.Length;
        for (int i = 0; i < page.Count; i++)
        {
            if (page.GetRecordOffset(i) + page.GetRecordLength(i) != end)
                return false;
            end = page.GetRecordOffset(i);
        }
        return true;
    }

    // Zeroes the run fields, the tail word and the gap.
    private static void Mask(in Page page, Span<byte> bytes, PageFormat format)
    {
        if (page.IsLeaf)
        {
            for (int i = 0; i < page.Count; i++)
            {
                int p = format.EntriesOffset + i * format.LeafEntrySize;
                if (format.WideIndent)
                    bytes.Slice(p + 2, 2).Clear();
                else
                    bytes[p + 1] = 0;
            }
        }
        int tail = page.TailOffset;
        int gapStart = tail + format.EntryOffsetPosition + 2;
        bytes[tail..(tail + format.EntryOffsetPosition)].Clear();
        bytes[gapStart..page.FreeOffset].Clear();
    }

    /// <summary>Compares written bytes with a section as they arrive; keeps one buffer.</summary>
    private sealed class SectionComparer(Section expected) : IBufferWriter<byte>, IDisposable
    {
        private byte[] buffer = ArrayPool<byte>.Shared.Rent(1 << 16);
        private long position;
        private long firstMismatch = -1;

        public void Advance(int count)
        {
            long available = Math.Max(0, Math.Min(count, expected.Length - position));
            var stored = expected.GetSpan(position, (int)available);
            if (firstMismatch < 0)
            {
                int diff = buffer.AsSpan(0, (int)available).CommonPrefixLength(stored);
                if (diff < available || available < count)
                    firstMismatch = position + diff;
            }
            position += count;
        }

        public Memory<byte> GetMemory(int sizeHint = 0) => Ensure(sizeHint);

        public Span<byte> GetSpan(int sizeHint = 0) => Ensure(sizeHint);

        private byte[] Ensure(int sizeHint)
        {
            if (sizeHint > buffer.Length)
            {
                ArrayPool<byte>.Shared.Return(buffer);
                buffer = ArrayPool<byte>.Shared.Rent(sizeHint);
            }
            return buffer;
        }

        public string? GetResult()
        {
            if (firstMismatch >= 0)
                return $"first difference at 0x{firstMismatch:X} of 0x{expected.Length:X}";
            return position == expected.Length ? null : $"wrote 0x{position:X} of 0x{expected.Length:X} bytes";
        }

        public void Dispose() => ArrayPool<byte>.Shared.Return(buffer);
    }
}
