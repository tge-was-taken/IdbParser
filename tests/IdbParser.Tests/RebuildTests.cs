using IdbParser.Id0;

namespace IdbParser.Tests;

public class RebuildTests
{
    public static IEnumerable<string> AllSamples() => Samples.All();

    private readonly record struct FillStats(int Pages, double MinFill, double AverageFill);

    /// <summary>Rebuilt ID0 section mapped from a temp file, deleted on dispose.</summary>
    private sealed unsafe class RebuiltTree : IDisposable
    {
        private readonly string path = Path.Combine(Path.GetTempPath(), $"idbparser-test-{Guid.NewGuid():N}.id0");
        private readonly MappedFile mapped;

        public RebuiltTree(BTree source)
        {
            using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1))
            using (var output = new FileOutput(stream.SafeFileHandle))
            {
                Id0Writer.WriteRebuiltSection(source, output);
                output.Flush();
            }
            mapped = MappedFile.Open(path);
            Tree = new BTree(new Section(SectionKind.Id0, mapped.Pointer, mapped.Length, mapped));
        }

        public BTree Tree { get; }

        public void Dispose()
        {
            mapped.Dispose();
            File.Delete(path);
        }
    }

    private static string? CompareStreams(BTree expected, BTree actual)
    {
        var a = expected.CreateCursor();
        var b = actual.CreateCursor();
        bool va = a.MoveFirst(), vb = b.MoveFirst();
        long n = 0;
        for (; va && vb; va = a.MoveNext(), vb = b.MoveNext(), n++)
        {
            if (!a.Key.SequenceEqual(b.Key) || !a.Value.SequenceEqual(b.Value))
                return $"record {n}: {Convert.ToHexString(b.Key)}, expected {Convert.ToHexString(a.Key)}";
        }
        return va == vb ? null : $"record streams end at different places after {n} records";
    }

    // Every page reachable once, leaves at one depth, no empty page below the root, leaf indents
    // equal the common prefix with the previous key, records packed down from the page end.
    private static string? Verify(BTree tree, out FillStats fill)
    {
        fill = default;
        var header = tree.Header;
        if (header.FirstFreePage != 0 || tree.SectionPageCount != header.PageCount + 1 || header.RootPage != header.PageCount)
            return $"header: first free {header.FirstFreePage}, pages {header.PageCount}, section pages {tree.SectionPageCount}, root {header.RootPage}";
        var seen = new bool[tree.SectionPageCount];
        var stack = new Stack<(uint Page, int Depth)>();
        stack.Push((tree.RootPage, 1));
        int leafDepth = -1;
        long records = 0;
        int pages = 0;
        double minFill = 1, fillSum = 0;
        var format = tree.Format;
        int capacity = tree.PageSize - format.EntriesOffset - format.EntryOffsetPosition - 2;
        Span<byte> previous = stackalloc byte[BTree.MaxKeyLength];
        Span<byte> key = stackalloc byte[BTree.MaxKeyLength];
        while (stack.TryPop(out var item))
        {
            if (seen[item.Page])
                return $"page {item.Page} reached twice";
            seen[item.Page] = true;
            var page = tree.GetPage(item.Page);
            records += page.Count;
            if (page.Count == 0 && item.Page != tree.RootPage)
                return $"page {item.Page} is empty";

            int expectedOffset = tree.PageSize, used = 0, previousLength = 0;
            for (int i = 0; i < page.Count; i++)
            {
                int length = page.GetRecordLength(i);
                expectedOffset -= length;
                if (page.GetRecordOffset(i) != expectedOffset)
                    return $"page {item.Page} entry {i}: record at {page.GetRecordOffset(i)}, expected {expectedOffset}";
                used += length + (page.IsLeaf ? format.LeafEntrySize : format.IndexEntrySize);
                if (!page.IsLeaf)
                    continue;
                int keyLength = BTree.ApplyLeafEntry(page, i, key, previousLength, out _, out _);
                int prefix = i == 0 ? 0 : previous[..previousLength].CommonPrefixLength(key[..keyLength]);
                if (page.GetIndent(i) != (format.WideIndent ? prefix : Math.Min(prefix, 255)))
                    return $"page {item.Page} entry {i}: indent {page.GetIndent(i)}, common prefix {prefix}";
                key[..keyLength].CopyTo(previous);
                previousLength = keyLength;
            }
            if (page.FreeOffset != expectedOffset || page.TailWord != 0)
                return $"page {item.Page}: free offset {page.FreeOffset}, tail word {page.TailWord}";
            if (used > capacity)
                return $"page {item.Page}: {used} bytes used of {capacity}";
            if (item.Page != tree.RootPage)
            {
                double share = (double)used / capacity;
                minFill = Math.Min(minFill, share);
                fillSum += share;
                pages++;
            }

            if (page.IsLeaf)
            {
                if (leafDepth < 0)
                    leafDepth = item.Depth;
                else if (leafDepth != item.Depth)
                    return $"leaf {item.Page} at depth {item.Depth}, others at {leafDepth}";
                continue;
            }
            for (int slot = 0; slot <= page.Count; slot++)
                stack.Push((page.GetChildOfSlot(slot), item.Depth + 1));
        }
        for (uint p = 1; p < seen.Length; p++)
        {
            if (!seen[p])
                return $"page {p} is not reachable";
        }
        if (records != header.RecordCount)
            return $"{records} records in pages, header says {header.RecordCount}";
        fill = new FillStats(pages, pages == 0 ? 1 : minFill, pages == 0 ? 1 : fillSum / pages);
        return null;
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task RebuildKeepsRecordStream(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.Id0.Version == BTreeVersion.V15)
            Skip.Test("B-tree 1.5 rebuild is not supported");
        using var rebuilt = new RebuiltTree(idb.Id0);
        var tree = rebuilt.Tree;
        await Assert.That(CompareStreams(idb.Id0, tree)).IsNull();
        await Assert.That(Verify(tree, out var fill)).IsNull();
        await Assert.That(tree.RecordCount).IsEqualTo(idb.Id0.RecordCount);
        await Assert.That(tree.Version).IsEqualTo(idb.Id0.Version);
        await Assert.That(tree.Header.Unknown).IsEqualTo(idb.Id0.Header.Unknown);
        if (fill.Pages > 0)
        {
            await Assert.That(fill.MinFill).IsGreaterThanOrEqualTo(0.35);
            await Assert.That(fill.AverageFill).IsBetween(0.70, 0.86);
        }

        // Point lookups walk the index pages, not only the scan order.
        int step = Math.Max(1, (int)(idb.Id0.RecordCount / 2000));
        int i = 0, missing = 0;
        foreach (var record in idb.Id0.EnumerateAll())
        {
            if (i++ % step != 0)
                continue;
            if (!tree.TryGetValue(record.Key, out var value) || !value.SequenceEqual(record.Value))
                missing++;
        }
        await Assert.That(missing).IsEqualTo(0);
    }

    [Test]
    [Arguments(11, 40)]
    [Arguments(12, 5000)]
    public async Task RebuildWritesEdits(int seed, int edits)
    {
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        var tree = idb.Id0;
        var random = new Random(seed);
        var keys = new List<byte[]>();
        foreach (var record in tree.EnumerateAll())
            keys.Add(record.Key.ToArray());
        var overlay = tree.GetOrCreateOverlay();
        for (int i = 0; i < edits; i++)
        {
            var key = keys[random.Next(keys.Count)];
            switch (random.Next(3))
            {
                case 0:
                    overlay.Delete(key);
                    break;
                case 1:
                    overlay.Set(key, new byte[random.Next(Id0Overlay.MaxValueLength + 1)]);
                    break;
                default:
                    var longer = new byte[Math.Min(Id0Overlay.MaxKeyLength, key.Length + random.Next(1, 300))];
                    key.CopyTo(longer, 0);
                    random.NextBytes(longer.AsSpan(key.Length));
                    overlay.Set(longer, new byte[random.Next(64)]);
                    break;
            }
        }
        using var rebuilt = new RebuiltTree(tree);
        await Assert.That(CompareStreams(tree, rebuilt.Tree)).IsNull();
        await Assert.That(Verify(rebuilt.Tree, out _)).IsNull();
    }

    [Test]
    public async Task RebuildDeletesEverything()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var tree = idb.Id0;
        var keys = new List<byte[]>();
        foreach (var record in tree.EnumerateAll())
            keys.Add(record.Key.ToArray());
        var overlay = tree.GetOrCreateOverlay();
        foreach (var key in keys.Skip(1))
            overlay.Delete(key);
        using (var one = new RebuiltTree(tree))
        {
            await Assert.That(CompareStreams(tree, one.Tree)).IsNull();
            await Assert.That(one.Tree.Header.PageCount).IsEqualTo(1U);
        }
        overlay.Delete(keys[0]);
        using var none = new RebuiltTree(tree);
        await Assert.That(none.Tree.RecordCount).IsEqualTo(0U);
        await Assert.That(none.Tree.CreateCursor().MoveFirst()).IsFalse();
    }

    [Test]
    [Arguments(Samples.CtData)]
    [Arguments(Samples.NotepadZstd)]
    [Arguments("kernel32-v6.5.idb")]
    [Arguments("kernel32-v7.6.idb")]
    public async Task WriterRebuildsEditedId0(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var node = idb.Netnodes.CreateNode("$ rebuild test");
        node.SetSupval(3, "edited\0"u8);
        string output = Path.Combine(Path.GetTempPath(), $"idbparser-test-{Guid.NewGuid():N}{Path.GetExtension(name)}");
        try
        {
            IdbWriter.Write(idb, output);
            using var written = IdbFile.Open(output);
            await Assert.That(written.Id0.Overlay).IsNull();
            await Assert.That(CompareStreams(idb.Id0, written.Id0)).IsNull();
            await Assert.That(written.Netnodes.TryGetNode("$ rebuild test", out var found)).IsTrue();
            await Assert.That(found.GetSupString(3)).IsEqualTo("edited");
            foreach (var kind in new[] { SectionKind.Id1, SectionKind.Nam, SectionKind.Til, SectionKind.Id2 })
            {
                var a = idb.GetSection(kind);
                var b = written.GetSection(kind);
                await Assert.That(a is null ? b is null : b is not null && a.AsSpan().SequenceEqual(b.AsSpan())).IsTrue();
            }
        }
        finally
        {
            File.Delete(output);
        }
    }
}
