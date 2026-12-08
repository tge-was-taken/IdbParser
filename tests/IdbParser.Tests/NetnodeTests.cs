using IdbParser.Netnodes;

namespace IdbParser.Tests;

public class NetnodeTests
{
    private const ulong RootNode64 = 0xFF00000000000002;
    private const ulong WinMain = 0x1400101D8;

    [Test]
    public async Task FindsRootNodeByName()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var nodes = idb.Netnodes;
        await Assert.That(nodes.TryGetNodeId("Root Node", out ulong id)).IsTrue();
        await Assert.That(id).IsEqualTo(RootNode64);
        await Assert.That(nodes.GetNode(id).GetName()).IsEqualTo("Root Node");
        await Assert.That(nodes.TryGetNodeId("no such name", out _)).IsFalse();
    }

    [Test]
    public async Task ReadsRootNodeValues()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var root = idb.Netnodes.GetNode(RootNode64);
        await Assert.That(root.GetSupString(1303)).IsEqualTo("9.3");
        await Assert.That(root.GetSupString(1)).IsEqualTo("Portable executable for AMD64 (PE)");
        await Assert.That(root.GetAltval(unchecked((ulong)-1))).IsEqualTo(0x398UL);
        await Assert.That(root.GetAltval(unchecked((ulong)-6))).IsEqualTo(0x140000000UL);
        await Assert.That(root.TryGetSupval(1302, out var md5) ? md5.Length : -1).IsEqualTo(16);
        await Assert.That(root.TryGetAltval(12345, out _)).IsFalse();
        await Assert.That(ValueText(root)).EndsWith("np_z.exe");
    }

    [Test]
    public async Task ResolvesAddressNames()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var nodes = idb.Netnodes;
        await Assert.That(nodes.TryGetNodeId("wWinMain", out ulong ea)).IsTrue();
        await Assert.That(ea).IsEqualTo(WinMain);
        var node = nodes.GetNode(ea);
        await Assert.That(node.GetName()).IsEqualTo("wWinMain");
        await Assert.That(node.GetSupString(0x3001)).StartsWith("\nhInstance");
        await Assert.That(node.TryGetCharval(0x140001940, out byte xref, NetnodeTag.CodeXrefFrom)).IsTrue();
        await Assert.That(xref).IsEqualTo((byte)0x11);
    }

    [Test]
    public async Task IndexNavigationMatchesEnumeration()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var root = idb.Netnodes.GetNode(RootNode64);
        var indexes = Indexes(root, NetnodeTag.Sup);
        await Assert.That(indexes.Count).IsGreaterThan(5);
        await Assert.That(indexes).IsInOrder();

        var walked = new List<ulong>();
        for (bool ok = root.TryGetFirstIndex(NetnodeTag.Sup, out ulong i); ok; ok = root.TryGetNextIndex(NetnodeTag.Sup, i, out i))
            walked.Add(i);
        await Assert.That(walked.SequenceEqual(indexes)).IsTrue();

        var back = new List<ulong>();
        for (bool ok = root.TryGetLastIndex(NetnodeTag.Sup, out ulong i); ok; ok = root.TryGetPrevIndex(NetnodeTag.Sup, i, out i))
            back.Add(i);
        back.Reverse();
        await Assert.That(back.SequenceEqual(indexes)).IsTrue();

        // Negative altval indexes sort last; -1 is the last.
        await Assert.That(root.TryGetLastIndex(NetnodeTag.Alt, out ulong lastAlt)).IsTrue();
        await Assert.That(lastAlt).IsEqualTo(ulong.MaxValue);
    }

    [Test]
    public async Task BlobJoinsConsecutiveElements()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var root = idb.Netnodes.GetNode(RootNode64);
        // S 1302 (MD5) and S 1303 ("9.3") are adjacent; S 1304 is absent.
        byte[] expected = [.. Supval(root, 1302), .. Supval(root, 1303)];
        await Assert.That(root.TryGetSupval(1304, out _)).IsFalse();
        await Assert.That(root.GetBlobSize(1302, NetnodeTag.Sup)).IsEqualTo((long)expected.Length);
        await Assert.That(root.GetBlob(1302, NetnodeTag.Sup).SequenceEqual(expected)).IsTrue();
        await Assert.That(root.GetBlobSize(7777, NetnodeTag.Sup)).IsEqualTo(0L);
    }

    [Test]
    public async Task EnumeratesNodesAndNames()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var nodes = idb.Netnodes;
        var (count, ascending, hasRoot, hasWinMain) = ScanNodes(nodes);
        await Assert.That(ascending).IsTrue();
        await Assert.That(hasRoot).IsTrue();
        await Assert.That(hasWinMain).IsTrue();
        await Assert.That(count).IsEqualTo(CountNodesByWalk(idb));

        var (names, found) = ScanNames(nodes, "wWinMain"u8.ToArray());
        await Assert.That(names).IsGreaterThan(100);
        await Assert.That(found).IsEqualTo(WinMain);
    }

    [Test]
    public async Task UsesFourByteWordsInIda1()
    {
        using var idb = IdbFile.Open(Samples.Get("default.exe.idb"));
        await Assert.That(idb.Netnodes.WordSize).IsEqualTo(4);
        await Assert.That(idb.Netnodes.TryGetNodeId("Root Node", out ulong id)).IsTrue();
        await Assert.That(id).IsEqualTo(0xFF000002UL);
        var root = idb.Netnodes.GetNode(id);
        await Assert.That(root.GetSupString(1303)).IsEqualTo("7.5");
        await Assert.That(root.TryGetLastIndex(NetnodeTag.Alt, out ulong last)).IsTrue();
        await Assert.That(last).IsEqualTo(0xFFFFFFFFUL);
    }

    [Test]
    public async Task ReadsOldBTreeNetnodes()
    {
        using var idb = IdbFile.Open(Samples.Get("kernel32-v5.0.idb"));
        await Assert.That(idb.Netnodes.TryGetNodeId("Root Node", out ulong id)).IsTrue();
        // IDA 5.0 numbers the root node 0xFF000001, later versions 0xFF000002.
        await Assert.That(id).IsEqualTo(0xFF000001UL);
        await Assert.That(idb.Netnodes.GetNode(id).GetName()).IsEqualTo("Root Node");
    }

    private static string ValueText(Netnode node) =>
        node.TryGetValue(out var value) ? System.Text.Encoding.UTF8.GetString(value).TrimEnd('\0') : "";

    private static byte[] Supval(Netnode node, ulong index) =>
        node.TryGetSupval(index, out var value) ? value.ToArray() : [];

    private static List<ulong> Indexes(Netnode node, NetnodeTag tag)
    {
        var result = new List<ulong>();
        foreach (var record in node.EnumerateTag(tag))
        {
            if (record.HasIndex)
                result.Add(record.Index);
        }
        return result;
    }

    private static (long Count, bool Ascending, bool HasRoot, bool HasWinMain) ScanNodes(NetnodeStore nodes)
    {
        long count = 0;
        bool ascending = true, hasRoot = false, hasWinMain = false;
        ulong previous = 0;
        foreach (ulong id in nodes.EnumerateNodeIds())
        {
            if (count > 0 && id <= previous)
                ascending = false;
            hasRoot |= id == RootNode64;
            hasWinMain |= id == WinMain;
            previous = id;
            count++;
        }
        return (count, ascending, hasRoot, hasWinMain);
    }

    private static long CountNodesByWalk(IdbFile idb)
    {
        int word = idb.Header.WordSize;
        long count = 0;
        ulong previous = 0;
        foreach (var record in idb.Id0.EnumeratePrefix("."u8))
        {
            if (!NetnodeKey.TryParse(record.Key, word, out ulong node, out _, out _))
                continue;
            if (count == 0 || node != previous)
                count++;
            previous = node;
        }
        return count;
    }

    private static (int Count, ulong Found) ScanNames(NetnodeStore nodes, byte[] wanted)
    {
        int count = 0;
        ulong found = 0;
        foreach (var name in nodes.EnumerateNames())
        {
            count++;
            if (name.Name.SequenceEqual(wanted))
                found = name.Id;
        }
        return (count, found);
    }
}
