using System.Buffers;
using System.Buffers.Binary;

namespace IdbParser.Id0;

/// <summary>Page 0 fields (spec: ID0 B-tree, Header). <see cref="Unknown"/> is the byte before the magic.</summary>
public readonly record struct BTreeHeader(BTreeVersion Version, uint FirstFreePage, int PageSize, uint RootPage, uint RecordCount, uint PageCount, byte Unknown);

/// <summary>Encodes ID0 pages and whole sections (spec: ID0 B-tree).</summary>
public static class Id0Writer
{
    private const int V2TrailerOffset = 0x1D;
    private const byte V2Trailer = 0x01;
    private const int FreeListOffset = 8;

    public static int GetMagicOffset(BTreeVersion version) => version == BTreeVersion.V15 ? 0x0D : 0x13;

    private static ReadOnlySpan<byte> GetMagic(BTreeVersion version) => version switch
    {
        BTreeVersion.V15 => "B-tree v 1.5 (C) Pol 1990\0"u8,
        BTreeVersion.V16 => "B-tree v 1.6 (C) Pol 1990\0"u8,
        _ => "B-tree v2\0"u8,
    };

    /// <summary>Page 0: header fields, magic, and in 2.0 the 0x01 byte after the magic; the rest zero.</summary>
    public static void WriteHeaderPage(in BTreeHeader header, Span<byte> page)
    {
        page.Clear();
        if (header.Version == BTreeVersion.V15)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(page, checked((ushort)header.FirstFreePage));
            BinaryPrimitives.WriteUInt16LittleEndian(page[0x02..], checked((ushort)header.PageSize));
            BinaryPrimitives.WriteUInt16LittleEndian(page[0x04..], checked((ushort)header.RootPage));
            BinaryPrimitives.WriteUInt32LittleEndian(page[0x06..], header.RecordCount);
            BinaryPrimitives.WriteUInt16LittleEndian(page[0x0A..], checked((ushort)header.PageCount));
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(page, header.FirstFreePage);
            BinaryPrimitives.WriteUInt16LittleEndian(page[0x04..], checked((ushort)header.PageSize));
            BinaryPrimitives.WriteUInt32LittleEndian(page[0x06..], header.RootPage);
            BinaryPrimitives.WriteUInt32LittleEndian(page[0x0A..], header.RecordCount);
            BinaryPrimitives.WriteUInt32LittleEndian(page[0x0E..], header.PageCount);
        }
        int magic = GetMagicOffset(header.Version);
        page[magic - 1] = header.Unknown;
        GetMagic(header.Version).CopyTo(page[magic..]);
        if (header.Version == BTreeVersion.V20)
            page[V2TrailerOffset] = V2Trailer;
    }

    /// <summary>
    /// Free-page directory: u32 count, u32 0, the page numbers, then <paramref name="stale"/>
    /// (bytes IDA leaves after the list) and zeros (spec: Free pages).
    /// </summary>
    public static void WriteFreeDirectory(ReadOnlySpan<uint> freePages, ReadOnlySpan<byte> stale, Span<byte> page)
    {
        page.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(page, (uint)freePages.Length);
        var list = page[FreeListOffset..];
        for (int i = 0; i < freePages.Length; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(list[(i * 4)..], freePages[i]);
        stale.CopyTo(list[(freePages.Length * 4)..]);
    }

    /// <summary>Free page: u32 0, u32 directory page, zeros.</summary>
    public static void WriteFreePage(uint directoryPage, Span<byte> page)
    {
        page.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(page[4..], directoryPage);
    }

    /// <summary>
    /// Re-encodes tree page <paramref name="number"/> from its decoded fields. Lossless keeps record
    /// offsets, run fields, the tail word and the gap bytes; canonical packs records from the page
    /// end in entry order, computes the run fields and writes tail word 0 and a zero gap.
    /// </summary>
    public static void WriteTreePage(BTree tree, uint number, bool canonical, Span<byte> destination)
    {
        var page = tree.EnterPage(number);
        var format = tree.Format;
        var w = new PageWriter(destination[..tree.PageSize], tree.Version, page.Preceding);
        for (int i = 0; i < page.Count; i++)
        {
            uint child = page.IsLeaf ? 0 : page.GetChildOfSlot(i + 1);
            int indent = page.IsLeaf ? page.GetIndent(i) : 0;
            int run = page.IsLeaf ? page.GetRun(i) : 0;
            page.GetRecord(i, out int keyStart, out int keyLength, out int valueStart, out int valueLength);
            var key = page.Data.Slice(keyStart, keyLength);
            var value = page.Data.Slice(valueStart, valueLength);
            if (canonical)
            {
                if (!w.TryAdd(child, indent, run, key, value))
                    Page.ThrowCorrupt(number, "records do not fit when packed");
            }
            else
            {
                w.Add(child, indent, run, key, value, page.GetRecordOffset(i));
            }
        }
        if (canonical)
        {
            w.ComputeRuns();
            w.Finish(0, default);
            return;
        }
        int gapStart = page.TailOffset + format.EntryOffsetPosition + 2;
        w.Finish(page.TailWord, page.Data[gapStart..page.FreeOffset]);
    }

    /// <summary>
    /// Writes a new tree holding the merged records of <paramref name="tree"/> and its overlay:
    /// packed pages, no free pages. Reads the records twice and keeps a few pages per level in memory.
    /// </summary>
    public static void WriteRebuiltSection(BTree tree, IBufferWriter<byte> output)
    {
        foreach (double _ in GetRebuildSteps(tree, output))
        {
        }
    }

    /// <summary><see cref="WriteRebuiltSection"/> in bounded steps; yields the share done.</summary>
    internal static IEnumerable<double> GetRebuildSteps(BTree tree, IBufferWriter<byte> output)
    {
        using var builder = new TreeBuilder(tree);
        foreach (double fraction in builder.Build(output))
            yield return fraction;
    }

    /// <summary>Writes every page of the section from the decoded tree, losslessly, one page at a time.</summary>
    public static void WriteSection(BTree tree, IBufferWriter<byte> output)
    {
        foreach (double _ in GetSectionSteps(tree, output))
        {
        }
    }

    /// <summary><see cref="WriteSection"/> in bounded steps; yields the share done.</summary>
    internal static IEnumerable<double> GetSectionSteps(BTree tree, IBufferWriter<byte> output)
    {
        const uint PagesPerStep = 64;
        long count = tree.SectionPageCount;
        for (uint first = 0; first < count; first += PagesPerStep)
        {
            uint n = (uint)Math.Min(PagesPerStep, count - first);
            WritePages(tree, first, n, output);
            yield return (double)(first + n) / count;
        }
    }

    private static void WritePages(BTree tree, uint first, uint count, IBufferWriter<byte> output)
    {
        int pageSize = tree.PageSize;
        var free = tree.GetFreePageList();
        var pages = new PageEnumerator(tree, free, first);
        for (uint i = 0; i < count && pages.MoveNext(); i++)
        {
            var info = pages.Current;
            var d = output.GetSpan(pageSize)[..pageSize];
            switch (info.Kind)
            {
                case PageKind.Header:
                    WriteHeaderPage(tree.Header, d);
                    break;
                case PageKind.FreeDirectory:
                    var directory = tree.GetPageBytes(info.Number);
                    WriteFreeDirectory(free, directory[(FreeListOffset + free.Length * 4)..], d);
                    break;
                case PageKind.Free:
                    WriteFreePage(tree.FirstFreePage, d);
                    break;
                default:
                    WriteTreePage(tree, info.Number, canonical: false, d);
                    break;
            }
            output.Advance(pageSize);
        }
    }
}
