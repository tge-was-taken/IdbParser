using System.Buffers.Binary;
using IdbParser.Id0;

namespace IdbParser.Tests;

public class PageTests
{
    public static IEnumerable<string> AllSamples() => Samples.All();

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task FreeDirectoryListsUnreachablePages(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var tree = idb.Id0;
        var reachable = GetReachablePages(tree);
        var kinds = new Dictionary<uint, PageKind>();
        foreach (var page in tree.EnumeratePages())
            kinds[page.Number] = page.Kind;

        await Assert.That((long)kinds.Count).IsEqualTo(tree.SectionPageCount);
        await Assert.That(kinds[0]).IsEqualTo(PageKind.Header);
        var treePages = kinds.Where(k => k.Value is PageKind.Index or PageKind.Leaf).Select(k => k.Key).ToHashSet();
        await Assert.That(treePages.SetEquals(reachable)).IsTrue();
        await Assert.That((uint)treePages.Count).IsEqualTo(tree.PageCount);
        int free = kinds.Count(k => k.Value == PageKind.Free);
        await Assert.That(free).IsEqualTo(tree.FreePageCount);
        await Assert.That(kinds.Count(k => k.Value == PageKind.FreeDirectory)).IsEqualTo(tree.FirstFreePage == 0 ? 0 : 1);
        await Assert.That(CheckFreePages(idb, kinds)).IsNull();
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task PageTailAndRecordsFollowSpec(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        await Assert.That(CheckPages(idb)).IsNull();
        await Assert.That(CheckHeaderPage(idb)).IsNull();
    }

    // Spec: pages written in one pass follow the run rule on every entry.
    [Test]
    [Arguments("FlawedGrace.idb", 0L)]
    [Arguments("kernel32-v6.3.idb", 1L)]
    [Arguments("kernel32-v6.4.i64", 1L)]
    public async Task LeafRunCountsFollowingSameIndent(string name, long mismatches)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var tree = idb.Id0;
        long bad = 0;
        foreach (var info in tree.EnumeratePages())
        {
            if (info.Kind != PageKind.Leaf)
                continue;
            var page = tree.GetPage(info.Number);
            for (int i = 0; i < page.Count; i++)
            {
                int run = 0;
                while (i + run + 1 < page.Count - 1 && page.GetIndent(i + run + 1) == page.GetIndent(i))
                    run++;
                if (page.GetRun(i) != run)
                    bad++;
            }
        }
        await Assert.That(bad).IsEqualTo(mismatches);
    }

    [Test]
    public async Task EnumeratePagesAllocatesNothing()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var tree = idb.Id0;
        CountLeaves(tree);
        long before = GC.GetAllocatedBytesForCurrentThread();
        int leaves = CountLeaves(tree);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        await Assert.That(leaves).IsEqualTo(362);
        await Assert.That(allocated).IsEqualTo(0L);
    }

    private static int CountLeaves(BTree tree)
    {
        int leaves = 0;
        foreach (var page in tree.EnumeratePages())
        {
            if (page.Kind == PageKind.Leaf)
                leaves++;
        }
        return leaves;
    }

    private static HashSet<uint> GetReachablePages(BTree tree)
    {
        var seen = new HashSet<uint>();
        var stack = new Stack<uint>();
        if (tree.RootPage != 0)
            stack.Push(tree.RootPage);
        while (stack.TryPop(out uint number))
        {
            if (!seen.Add(number))
                continue;
            var page = tree.GetPage(number);
            if (page.IsLeaf)
                continue;
            for (int slot = 0; slot <= page.Count; slot++)
                stack.Push(page.GetChildOfSlot(slot));
        }
        return seen;
    }

    // Spec: free directory is u32 count, u32 0, page list; each free page is u32 0, u32 directory, zero bytes.
    private static string? CheckFreePages(IdbFile idb, Dictionary<uint, PageKind> kinds)
    {
        var tree = idb.Id0;
        var section = idb.GetSection(SectionKind.Id0)!;
        foreach (var (number, kind) in kinds)
        {
            var bytes = section.GetSpan((long)number * tree.PageSize, tree.PageSize);
            if (kind == PageKind.FreeDirectory && BinaryPrimitives.ReadUInt32LittleEndian(bytes[4..]) != 0)
                return $"directory page {number}: second u32 not 0";
            if (kind == PageKind.Free
                && (BinaryPrimitives.ReadUInt32LittleEndian(bytes) != 0
                    || BinaryPrimitives.ReadUInt32LittleEndian(bytes[4..]) != tree.FirstFreePage
                    || bytes[8..].ContainsAnyExcept((byte)0)))
                return $"free page {number}: {Convert.ToHexString(bytes[..16])}";
        }
        return null;
    }

    // Spec: free offset = lowest record offset; records are contiguous and end at the page end.
    private static string? CheckPages(IdbFile idb)
    {
        var tree = idb.Id0;
        foreach (var info in tree.EnumeratePages())
        {
            if (info.Kind is not (PageKind.Index or PageKind.Leaf))
                continue;
            var page = tree.GetPage(info.Number);
            if (page.Count == 0)
                continue;
            int lowest = int.MaxValue, total = 0;
            for (int i = 0; i < page.Count; i++)
            {
                lowest = Math.Min(lowest, page.GetRecordOffset(i));
                total += page.GetRecordLength(i);
                if (page.IsLeaf && page.GetLeafPadding(i) != 0)
                    return $"page {info.Number} entry {i}: 1.6 padding {page.GetLeafPadding(i)}";
            }
            if (page.FreeOffset != lowest)
                return $"page {info.Number}: free offset {page.FreeOffset}, lowest record {lowest}";
            if (lowest + total != tree.PageSize)
                return $"page {info.Number}: records from {lowest} take {total} bytes";
            if (page.TailOffset + 6 > lowest)
                return $"page {info.Number}: tail entry overlaps records";
        }
        return null;
    }

    // Spec: page 0 after the magic is zero, except byte 0x1D = 1 in B-tree 2.0.
    private static string? CheckHeaderPage(IdbFile idb)
    {
        var tree = idb.Id0;
        var page = idb.GetSection(SectionKind.Id0)!.GetSpan(0, tree.PageSize);
        if (page[0x12] != 0)
            return "byte 0x12 not 0";
        int end = 0x13 + page[0x13..].IndexOf((byte)0) + 1;
        if (tree.Version == BTreeVersion.V20)
        {
            if (end != 0x1D || page[0x1D] != 1)
                return $"magic ends at 0x{end:X}, byte 0x1D = {page[0x1D]}";
            end++;
        }
        return page[end..].ContainsAnyExcept((byte)0) ? "nonzero bytes after the magic" : null;
    }
}
