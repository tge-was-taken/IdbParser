using System.Buffers;
using System.Buffers.Binary;
using IdbParser.Id0;

namespace IdbParser.Salvage;

/// <summary>
/// Recovers ID0 records by reading every page on its own (spec: ID0 B-tree, Page), without the
/// root or child links, then writes a new tree of the records found. B-tree 1.6 and 2.0 only.
/// </summary>
internal static class Id0Salvage
{
    private const int DefaultPageSize = 0x2000;

    public static byte[]? Run(ReadOnlySpan<byte> section, BTreeVersion fallbackVersion, SalvageReport report)
    {
        const SectionKind kind = SectionKind.Id0;
        var version = ReadVersion(section);
        int pageSize = 0;
        if (version is null)
        {
            report.Add(SalvageFaultKind.BadMagic, kind, 0x13, $"no B-tree magic in page 0; assuming {fallbackVersion}");
            version = fallbackVersion;
        }
        if (version == BTreeVersion.V15)
        {
            report.Add(SalvageFaultKind.BadHeaderField, kind, 0, "B-tree 1.5 is not salvaged");
            return null;
        }
        if (section.Length >= 0x12)
        {
            pageSize = BinaryPrimitives.ReadUInt16LittleEndian(section[4..]);
            report.Id0RecordsStated = BinaryPrimitives.ReadUInt32LittleEndian(section[0x0A..]);
            uint root = BinaryPrimitives.ReadUInt32LittleEndian(section[6..]);
            uint free = BinaryPrimitives.ReadUInt32LittleEndian(section);
            if (IsValidPageSize(pageSize))
            {
                long pages = section.Length / pageSize;
                if (root >= pages)
                    report.Add(SalvageFaultKind.BadHeaderField, kind, 6, $"root page {root} outside the {pages} pages");
                if (free >= pages)
                    report.Add(SalvageFaultKind.BadHeaderField, kind, 0, $"free page directory {free} outside the {pages} pages");
            }
        }
        if (!IsValidPageSize(pageSize))
        {
            report.Add(SalvageFaultKind.BadHeaderField, kind, 4, $"page size 0x{pageSize:X}; assuming 0x{DefaultPageSize:X}");
            pageSize = DefaultPageSize;
            report.Id0RecordsStated = null;
        }
        if (section.Length % pageSize != 0)
            report.Add(SalvageFaultKind.Truncated, kind, section.Length, $"section is not a whole number of 0x{pageSize:X} pages; the partial page is read too");

        var format = PageFormat.Get(version.Value);
        var records = new SortedDictionary<byte[], byte[]>(ByteArrayComparer.Instance);
        long pageCount = (section.Length + pageSize - 1) / pageSize;
        for (long number = 1; number < pageCount; number++)
        {
            long start = number * pageSize;
            var page = section.Slice(checked((int)start), (int)Math.Min(pageSize, section.Length - start));
            ReadPage(page, format, (uint)number, pageCount, start, records, report);
        }

        report.Id0RecordsRecovered = records.Count;
        if (report.Id0RecordsStated is { } stated && stated > records.Count)
            report.Add(SalvageFaultKind.RecordsLost, kind, 0x0A, $"header states {stated} records, {records.Count} recovered");
        RestoreRangeValues(records, report);
        return Write(version.Value, pageSize, records, report);
    }

    private static readonly (string Name, uint Size64, uint Size32)[] RangeNodes =
    [
        ("$ segs", 0xC0, 0x68),
        ("$ funcs", 0x90, 0x78),
        ("$ fileregions", 0x18, 0x10),
        ("$ sourcefiles", 0x18, 0x10),
        ("$ hidden_ranges", 0x30, 0x28),
    ];

    /// <summary>Rewrites a lost V value of a range node (spec: Range node value); IDA refuses the database without it.</summary>
    private static void RestoreRangeValues(SortedDictionary<byte[], byte[]> records, SalvageReport report)
    {
        var added = new List<KeyValuePair<byte[], byte[]>>();
        foreach (var (key, value) in records)
        {
            int word = key.Length - 2;
            if (key[0] != (byte)'.' || key[^1] != (byte)'N' || (word != 4 && word != 8))
                continue;
            var name = value.AsSpan().TrimEnd((byte)0);
            foreach (var node in RangeNodes)
            {
                if (!name.SequenceEqual(System.Text.Encoding.ASCII.GetBytes(node.Name)))
                    continue;
                byte[] valueKey = [.. key[..^1], (byte)'V'];
                if (records.ContainsKey(valueKey))
                    break;
                var restored = new byte[word == 8 ? 28 : 20];
                var id = key.AsSpan(1, word);
                for (int i = 0; i < word; i++)
                    restored[i] = id[word - 1 - i];
                BinaryPrimitives.WriteUInt32LittleEndian(restored.AsSpan(word), word == 8 ? node.Size64 : node.Size32);
                added.Add(new(valueKey, restored));
                report.Add(SalvageFaultKind.RecordsLost, SectionKind.Id0, 0, $"{node.Name} V value lost; rewritten");
                break;
            }
        }
        foreach (var (key, value) in added)
            records[key] = value;
        report.Id0RecordsRecovered += added.Count;
    }

    private static bool IsValidPageSize(int size) => size >= 0x200 && size <= 0x10000 && (size & (size - 1)) == 0;

    private static BTreeVersion? ReadVersion(ReadOnlySpan<byte> section)
    {
        if (section.Length < 0x20)
            return null;
        if (section[0x13..].StartsWith("B-tree v2"u8))
            return BTreeVersion.V20;
        if (section[0x13..].StartsWith("B-tree v 1.6"u8))
            return BTreeVersion.V16;
        if (section[0x0D..].StartsWith("B-tree v 1.5"u8))
            return BTreeVersion.V15;
        return null;
    }

    // Reads one page as its header says, or as the other page type when that reads with fewer faults.
    private static void ReadPage(ReadOnlySpan<byte> page, PageFormat format, uint number, long pageCount, long start,
        SortedDictionary<byte[], byte[]> records, SalvageReport report)
    {
        if (page.Length < format.EntriesOffset + 8)
        {
            report.Add(SalvageFaultKind.Truncated, SectionKind.Id0, start, $"page {number} is {page.Length} bytes; dropped");
            return;
        }
        uint preceding = BinaryPrimitives.ReadUInt32LittleEndian(page);
        int count = BinaryPrimitives.ReadUInt16LittleEndian(page[format.CountOffset..]);
        // Empty pages, and free pages: u32 0, u32 directory page, zeros (spec: Free pages).
        if (count == 0 || (preceding == 0 && !page[8..].ContainsAnyExcept((byte)0)))
            return;
        bool declaredLeaf = preceding == 0;
        if (!declaredLeaf && preceding >= pageCount)
            report.Add(SalvageFaultKind.BadPage, SectionKind.Id0, start, $"page {number}: preceding page {preceding} outside the section");
        if (!Fits(page, format, declaredLeaf, count))
        {
            int inferred = InferCount(page, format, declaredLeaf, pageCount);
            report.Add(SalvageFaultKind.BadPage, SectionKind.Id0, start, $"page {number}: entry count {count} exceeds the page; {inferred} entries from the tail entry");
            count = inferred;
        }
        var read = Parse(page, format, declaredLeaf, count, pageCount);
        if (read.Errors.Count > 0 && Fits(page, format, !declaredLeaf, count))
        {
            var other = Parse(page, format, !declaredLeaf, count, pageCount);
            if (other.Errors.Count < read.Errors.Count)
            {
                report.Add(SalvageFaultKind.BadPage, SectionKind.Id0, start, $"page {number}: bad page type, read as {(declaredLeaf ? "an index" : "a leaf")} page");
                read = other;
            }
        }
        foreach (string error in read.Errors)
            report.Add(SalvageFaultKind.BadRecord, SectionKind.Id0, start, $"page {number}: {error}");
        foreach (var (key, value) in read.Records)
        {
            if (!records.TryAdd(key, value))
                report.Add(SalvageFaultKind.DuplicateRecord, SectionKind.Id0, start, $"key {Convert.ToHexString(key)} on two pages; first kept");
        }
    }

    private static bool Fits(ReadOnlySpan<byte> page, PageFormat format, bool leaf, int count) =>
        GetEntriesEnd(format, leaf, count) <= page.Length;

    // Entries plus the tail entry.
    private static int GetEntriesEnd(PageFormat format, bool leaf, int count) =>
        format.EntriesOffset + count * (leaf ? format.LeafEntrySize : format.IndexEntrySize) + format.EntryOffsetPosition + 2;

    // Largest count whose tail entry holds the lowest record offset of the entries before it (spec: Page, tail entry).
    private static int InferCount(ReadOnlySpan<byte> page, PageFormat format, bool leaf, long pageCount)
    {
        int entrySize = leaf ? format.LeafEntrySize : format.IndexEntrySize;
        int lowest = int.MaxValue;
        int best = 0;
        for (int c = 1; Fits(page, format, leaf, c); c++)
        {
            int entry = format.EntriesOffset + (c - 1) * entrySize;
            int offset = BinaryPrimitives.ReadUInt16LittleEndian(page[(entry + format.EntryOffsetPosition)..]);
            if (offset < GetEntriesEnd(format, leaf, c) || offset >= page.Length)
                break;
            lowest = Math.Min(lowest, offset);
            int tail = BinaryPrimitives.ReadUInt16LittleEndian(page[(entry + entrySize + format.EntryOffsetPosition)..]);
            if (tail == lowest && Parse(page, format, leaf, c, pageCount).Errors.Count == 0)
                best = c;
        }
        return best;
    }

    private sealed record PageRead(List<KeyValuePair<byte[], byte[]>> Records, List<string> Errors);

    // Every entry that reads; after a bad leaf record the next entries keep only the indent it shared with the key before it.
    private static PageRead Parse(ReadOnlySpan<byte> page, PageFormat format, bool leaf, int count, long pageCount)
    {
        var read = new PageRead(new List<KeyValuePair<byte[], byte[]>>(count), []);
        int entrySize = leaf ? format.LeafEntrySize : format.IndexEntrySize;
        int entriesEnd = GetEntriesEnd(format, leaf, count);
        // Full key of the previous entry, or after a bad entry the prefix it is known to share with it.
        byte[] previous = [];
        byte[] lastKept = [];
        for (int i = 0; i < count; i++)
        {
            int entry = format.EntriesOffset + i * entrySize;
            int indent = 0;
            if (leaf)
            {
                indent = format.WideIndent ? BinaryPrimitives.ReadUInt16LittleEndian(page[entry..]) : page[entry];
                if (indent > previous.Length)
                {
                    read.Errors.Add($"entry {i}: indent {indent} longer than the known key ({previous.Length} bytes); dropped");
                    continue;
                }
            }
            else
            {
                uint child = BinaryPrimitives.ReadUInt32LittleEndian(page[entry..]);
                if (child == 0 || child >= pageCount)
                    read.Errors.Add($"entry {i}: child page {child} outside the section; record kept");
            }
            int offset = BinaryPrimitives.ReadUInt16LittleEndian(page[(entry + format.EntryOffsetPosition)..]) + format.RecordPrefix;
            if (!TryReadRecord(page, offset, entriesEnd, out var stored, out var value))
            {
                read.Errors.Add($"entry {i}: record at 0x{offset:X} outside the page; dropped");
                previous = previous[..indent];
                continue;
            }
            byte[] key = leaf ? [.. previous.AsSpan(0, indent), .. stored] : stored.ToArray();
            if (key.Length == 0 || key.Length > BTree.MaxKeyLength || (read.Records.Count > 0 && key.AsSpan().SequenceCompareTo(lastKept) <= 0))
            {
                read.Errors.Add($"entry {i}: {(key.Length == 0 ? "empty key" : key.Length > BTree.MaxKeyLength ? $"key of {key.Length} bytes" : "key out of order")}; dropped");
                previous = previous[..Math.Min(indent, previous.Length)];
                continue;
            }
            read.Records.Add(new(key, value.ToArray()));
            previous = lastKept = key;
        }
        return read;
    }

    private static bool TryReadRecord(ReadOnlySpan<byte> page, int offset, int entriesEnd, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> value)
    {
        key = value = default;
        if (offset < entriesEnd || offset + 2 > page.Length)
            return false;
        int keyLength = BinaryPrimitives.ReadUInt16LittleEndian(page[offset..]);
        int at = offset + 2 + keyLength;
        if (at + 2 > page.Length)
            return false;
        int valueLength = BinaryPrimitives.ReadUInt16LittleEndian(page[at..]);
        if (at + 2 + valueLength > page.Length)
            return false;
        key = page.Slice(offset + 2, keyLength);
        value = page.Slice(at + 2, valueLength);
        return true;
    }

    private static unsafe byte[] Write(BTreeVersion version, int pageSize, SortedDictionary<byte[], byte[]> records, SalvageReport report)
    {
        using var empty = new NativeBuffer(pageSize);
        var header = new BTreeHeader(version, 0, pageSize, 0, 0, 0, 0);
        Id0Writer.WriteHeaderPage(header, new Span<byte>(empty.Pointer, pageSize));
        var tree = new BTree(new Section(SectionKind.Id0, empty.Pointer, pageSize, null));
        var overlay = tree.GetOrCreateOverlay();
        foreach (var (key, value) in records)
        {
            if (key.Length > Id0Overlay.MaxKeyLength || value.Length > Id0Overlay.MaxValueLength)
            {
                report.Add(SalvageFaultKind.BadRecord, SectionKind.Id0, 0, $"key {Convert.ToHexString(key)}: {key.Length}-byte key, {value.Length}-byte value over the record limits; dropped");
                report.Id0RecordsRecovered--;
                continue;
            }
            overlay.Set(key, value);
        }
        var output = new ArrayBufferWriter<byte>();
        Id0Writer.WriteRebuiltSection(tree, output);
        return output.WrittenSpan.ToArray();
    }

    private sealed class ByteArrayComparer : IComparer<byte[]>
    {
        public static readonly ByteArrayComparer Instance = new();

        public int Compare(byte[]? x, byte[]? y) => x.AsSpan().SequenceCompareTo(y);
    }
}
