using System.Text;
using IdbParser.Id0;
using IdbParser.Netnodes;

namespace IdbParser.Tests;

public class OverlayTests
{
    private sealed class KeyComparer : IComparer<byte[]>
    {
        public static readonly KeyComparer Instance = new();

        public int Compare(byte[]? x, byte[]? y) => x.AsSpan().SequenceCompareTo(y);
    }

    private static SortedDictionary<byte[], byte[]> ReadAll(BTree tree)
    {
        var all = new SortedDictionary<byte[], byte[]>(KeyComparer.Instance);
        foreach (var record in tree.EnumerateAll())
            all.Add(record.Key.ToArray(), record.Value.ToArray());
        return all;
    }

    // Random sets and deletes on stored keys, on keys between them, before the first and after the last.
    private static void ApplyRandomEdits(BTree tree, SortedDictionary<byte[], byte[]> model, int seed, int count)
    {
        var random = new Random(seed);
        var keys = model.Keys.ToArray();
        var overlay = tree.GetOrCreateOverlay();
        for (int i = 0; i < count; i++)
        {
            byte[] key = random.Next(6) switch
            {
                0 => [0x00, (byte)random.Next(256)],
                1 => [0xFF, 0xFF, (byte)random.Next(256)],
                2 or 3 => keys[random.Next(keys.Length)],
                _ => [.. keys[random.Next(keys.Length)], (byte)random.Next(256)],
            };
            if (random.Next(3) == 0)
            {
                overlay.Delete(key);
                model.Remove(key);
            }
            else
            {
                var value = new byte[random.Next(12)];
                random.NextBytes(value);
                overlay.Set(key, value);
                model[key] = value;
            }
        }
    }

    private static List<(byte[] Key, byte[] Value)> Collect(BTreeRangeEnumerator records)
    {
        var list = new List<(byte[], byte[])>();
        foreach (var record in records)
            list.Add((record.Key.ToArray(), record.Value.ToArray()));
        return list;
    }

    private static string? Compare(IEnumerable<KeyValuePair<byte[], byte[]>> expected, List<(byte[] Key, byte[] Value)> actual)
    {
        int i = 0;
        foreach (var pair in expected)
        {
            if (i >= actual.Count)
                return $"missing {Convert.ToHexString(pair.Key)}";
            if (!pair.Key.AsSpan().SequenceEqual(actual[i].Key) || !pair.Value.AsSpan().SequenceEqual(actual[i].Value))
                return $"record {i}: {Convert.ToHexString(actual[i].Key)}, expected {Convert.ToHexString(pair.Key)}";
            i++;
        }
        return i == actual.Count ? null : $"{actual.Count - i} extra records";
    }

    [Test]
    [Arguments(1, 50)]
    [Arguments(2, 600)]
    [Arguments(3, 3000)]
    public async Task MergedEnumerationMatchesModel(int seed, int edits)
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var tree = idb.Id0;
        var model = ReadAll(tree);
        ApplyRandomEdits(tree, model, seed, edits);

        await Assert.That(Compare(model, Collect(tree.EnumerateAll()))).IsNull();

        var backward = new List<(byte[], byte[])>();
        var cursor = tree.CreateCursor();
        for (bool valid = cursor.MoveLast(); valid; valid = cursor.MovePrev())
            backward.Add((cursor.Key.ToArray(), cursor.Value.ToArray()));
        backward.Reverse();
        await Assert.That(Compare(model, backward)).IsNull();

        await Assert.That(Compare(model.Where(p => p.Key[0] == (byte)'N'), Collect(tree.EnumeratePrefix("N"u8)))).IsNull();
        byte[] start = [(byte)'.'], end = [(byte)'N'];
        await Assert.That(Compare(model.Where(p => p.Key.AsSpan().SequenceCompareTo(start) >= 0 && p.Key.AsSpan().SequenceCompareTo(end) < 0),
            Collect(tree.EnumerateRange(start, end)))).IsNull();
    }

    [Test]
    [Arguments(4)]
    [Arguments(5)]
    public async Task MergedLookupsAndSeeksMatchModel(int seed)
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var tree = idb.Id0;
        var model = ReadAll(tree);
        var stored = model.Keys.ToArray();
        ApplyRandomEdits(tree, model, seed, 800);
        var keys = model.Keys.ToArray();
        var random = new Random(seed);
        var cursor = tree.CreateCursor();
        int failures = 0;
        for (int i = 0; i < 4000; i++)
        {
            byte[] probe = random.Next(3) switch
            {
                0 => stored[random.Next(stored.Length)],
                1 => keys[random.Next(keys.Length)],
                _ => [.. stored[random.Next(stored.Length)][..^1]],
            };
            bool found = tree.TryGetValue(probe, out var value);
            if (found != model.TryGetValue(probe, out var expected) || (found && !value.SequenceEqual(expected)))
                failures++;

            var mode = (SeekMode)random.Next(5);
            int lower = Array.BinarySearch(keys, probe, KeyComparer.Instance);
            int exact = lower;
            if (lower < 0)
                lower = ~lower;
            int target = mode switch
            {
                SeekMode.Equal => exact >= 0 ? exact : -1,
                SeekMode.GreaterOrEqual => lower,
                SeekMode.Greater => exact >= 0 ? exact + 1 : lower,
                SeekMode.LessOrEqual => exact >= 0 ? exact : lower - 1,
                _ => lower - 1,
            };
            bool expectFound = target >= 0 && target < keys.Length;
            bool seek = cursor.Seek(probe, mode);
            if (seek != expectFound || (seek && !cursor.Key.SequenceEqual(keys[target])))
            {
                failures++;
                continue;
            }
            if (!seek)
                continue;

            // Step both ways from the seek position; the cursor turns around at each step.
            int step = random.Next(2) == 0 ? 1 : -1;
            for (int s = 0; s < 3; s++, step = -step)
            {
                bool moved = step > 0 ? cursor.MoveNext() : cursor.MovePrev();
                target += step;
                bool inRange = target >= 0 && target < keys.Length;
                if (moved != inRange || (moved && !cursor.Key.SequenceEqual(keys[target])))
                {
                    failures++;
                    break;
                }
                if (!moved)
                    break;
            }
        }
        await Assert.That(failures).IsEqualTo(0);
    }

    [Test]
    public async Task CursorFollowsEditsMadeWhileOpen()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var tree = idb.Id0;
        var model = ReadAll(tree);
        var keys = model.Keys.ToArray();
        var cursor = tree.CreateCursor();
        await Assert.That(cursor.Seek(keys[10])).IsTrue();

        var overlay = tree.GetOrCreateOverlay();
        overlay.Delete(keys[11]);
        byte[] inserted = [.. keys[12], 0x00];
        overlay.Set(inserted, [1, 2, 3]);

        await Assert.That(cursor.MoveNext()).IsTrue();
        await Assert.That(cursor.Key.SequenceEqual(keys[12])).IsTrue();
        await Assert.That(cursor.MoveNext()).IsTrue();
        await Assert.That(cursor.Key.SequenceEqual(inserted)).IsTrue();
        await Assert.That(cursor.Value.SequenceEqual(new byte[] { 1, 2, 3 })).IsTrue();
        await Assert.That(cursor.MovePrev()).IsTrue();
        await Assert.That(cursor.MovePrev()).IsTrue();
        await Assert.That(cursor.Key.SequenceEqual(keys[10])).IsTrue();
    }

    [Test]
    public async Task DeletesHideStoredRecords()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var tree = idb.Id0;
        var model = ReadAll(tree);
        var overlay = tree.GetOrCreateOverlay();
        foreach (var key in model.Keys)
            overlay.Delete(key);
        await Assert.That(Collect(tree.EnumerateAll()).Count).IsEqualTo(0);
        await Assert.That(tree.CreateCursor().MoveLast()).IsFalse();
        await Assert.That(tree.TryGetValue(model.Keys.First(), out _)).IsFalse();
        await Assert.That(tree.TryGetStoredValue(model.Keys.First(), out _)).IsTrue();

        overlay.Set("$ test"u8, "x"u8);
        var all = Collect(tree.EnumerateAll());
        await Assert.That(all.Count).IsEqualTo(1);
        await Assert.That(all[0].Key.AsSpan().SequenceEqual("$ test"u8)).IsTrue();
    }

    [Test]
    public async Task OverlayRejectsOversizedRecords()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var overlay = idb.Id0.GetOrCreateOverlay();
        await Assert.That(() => overlay.Set([], [])).Throws<ArgumentException>();
        await Assert.That(() => overlay.Set(new byte[Id0Overlay.MaxKeyLength + 1], [])).Throws<ArgumentException>();
        await Assert.That(() => overlay.Set([1], new byte[Id0Overlay.MaxValueLength + 1])).Throws<ArgumentException>();
    }

    [Test]
    public async Task EmptyOverlayKeepsScanAllocationFree()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var tree = idb.Id0;
        tree.GetOrCreateOverlay();
        long count = 0;
        foreach (var record in tree.EnumerateAll())
            count += record.Key.Length > 0 ? 1 : 0;
        long before = GC.GetAllocatedBytesForCurrentThread();
        count = 0;
        foreach (var record in tree.EnumerateAll())
            count += record.Key.Length > 0 ? 1 : 0;
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        await Assert.That(count).IsEqualTo(78717L);
        await Assert.That(allocated).IsLessThan(1024L);
    }

    [Test]
    public async Task NetnodeSettersReadBack()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var store = idb.Netnodes;
        var node = store.CreateNode();

        node.SetAltval(5, 0x1234_5678_9ABC);
        node.SetAltval(unchecked((ulong)-1), 7);
        node.SetSupval(1, "text\0"u8);
        node.SetHashval("key"u8, "value"u8);
        node.SetValue([9, 8, 7]);
        await Assert.That(node.GetAltval(5)).IsEqualTo(0x1234_5678_9ABCUL);
        await Assert.That(node.GetAltval(unchecked((ulong)-1))).IsEqualTo(7UL);
        await Assert.That(node.GetSupString(1)).IsEqualTo("text");
        await Assert.That(node.TryGetHashval("key", out var hash) && hash.SequenceEqual("value"u8)).IsTrue();
        await Assert.That(node.TryGetValue(out var value) && value.SequenceEqual(new byte[] { 9, 8, 7 })).IsTrue();
        await Assert.That(node.TryGetFirstIndex(NetnodeTag.Alt, out ulong first) && first == 5).IsTrue();

        node.DeleteAltval(5);
        node.DeleteHashval("key"u8);
        node.DeleteValue();
        await Assert.That(node.TryGetAltval(5, out _)).IsFalse();
        await Assert.That(node.TryGetHashval("key", out _)).IsFalse();
        await Assert.That(node.TryGetValue(out _)).IsFalse();
        await Assert.That(node.TryGetFirstIndex(NetnodeTag.Alt, out first) && first == unchecked((ulong)-1)).IsTrue();
    }

    [Test]
    public async Task BlobsSplitIntoChunks()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var node = idb.Netnodes.CreateNode();
        var data = new byte[2500];
        new Random(7).NextBytes(data);
        node.SetBlob(0x10, (NetnodeTag)'s', data);
        await Assert.That(node.GetBlob(0x10, (NetnodeTag)'s').AsSpan().SequenceEqual(data)).IsTrue();
        await Assert.That(node.TryGetSupval(0x12, out var last, (NetnodeTag)'s') && last.Length == 452).IsTrue();

        node.SetBlob(0x10, (NetnodeTag)'s', data.AsSpan(0, 100));
        await Assert.That(node.GetBlobSize(0x10, (NetnodeTag)'s')).IsEqualTo(100L);
        await Assert.That(node.TryGetSupval(0x11, out _, (NetnodeTag)'s')).IsFalse();
        node.DeleteBlob(0x10, (NetnodeTag)'s');
        await Assert.That(node.GetBlobSize(0x10, (NetnodeTag)'s')).IsEqualTo(0L);
    }

    [Test]
    public async Task NamesKeepLookupKeys()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var store = idb.Netnodes;
        var node = store.CreateNode("$ test node");
        await Assert.That(node.GetName()).IsEqualTo("$ test node");
        await Assert.That(store.TryGetNodeId("$ test node", out ulong id) && id == node.Id).IsTrue();

        node.SetName("$ renamed");
        await Assert.That(store.TryGetNodeId("$ test node", out _)).IsFalse();
        await Assert.That(store.TryGetNodeId("$ renamed", out id) && id == node.Id).IsTrue();
        await Assert.That(() => store.CreateNode().SetName("$ renamed")).Throws<InvalidOperationException>();
        await Assert.That(() => node.SetName("Root Node")).Throws<InvalidOperationException>();

        string longName = new('x', 700);
        node.SetName(longName);
        await Assert.That(node.GetName()).IsEqualTo(longName);
        await Assert.That(store.TryGetNodeId(longName, out id) && id == node.Id).IsTrue();
        await Assert.That(store.TryGetNodeId("$ renamed", out _)).IsFalse();

        var other = store.CreateNode();
        other.SetName(new string('y', 600));
        await Assert.That(GetLongNameId(other)).IsEqualTo(1UL);

        node.DeleteName();
        await Assert.That(node.TryGetName(out _)).IsFalse();
        await Assert.That(store.TryGetNodeId(longName, out _)).IsFalse();
        await Assert.That(store.GetNode(store.InternalNodeBase).GetBlobSize(0, NetnodeTag.Sup)).IsEqualTo(0L);
        await Assert.That(other.GetName()).IsEqualTo(new string('y', 600));
    }

    [Test]
    public async Task LongNameIdsFollowTheHighest()
    {
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        var node = idb.Netnodes.CreateNode();
        node.SetName(new string('z', 520));
        await Assert.That(GetLongNameId(node)).IsEqualTo(2UL);
        await Assert.That(node.GetName()).IsEqualTo(new string('z', 520));
    }

    private static ulong GetLongNameId(Netnode node)
    {
        if (!node.TryGetName(out var reference) || reference[0] != 0)
            throw new InvalidOperationException("not a long name");
        return NetnodeKey.ReadWord(reference[1..], reference.Length - 1);
    }

    private static ulong ReadMaxNode(BTree tree, bool stored)
    {
        bool found = stored ? tree.TryGetStoredValue("$ MAX NODE"u8, out var value) : tree.TryGetValue("$ MAX NODE"u8, out value);
        return found ? NetnodeKey.ReadLittleEndian(value) : throw new InvalidOperationException("no $ MAX NODE");
    }

    [Test]
    public async Task CreateNodeBumpsMaxNode()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var store = idb.Netnodes;
        var tree = idb.Id0;
        ulong max = ReadMaxNode(tree, stored: true);

        var first = store.CreateNode();
        var second = store.CreateNode("$ second");
        await Assert.That(first.Id).IsEqualTo(max + 1);
        await Assert.That(second.Id).IsEqualTo(max + 2);
        await Assert.That(ReadMaxNode(tree, stored: false)).IsEqualTo(max + 2);
        await Assert.That(tree.TryGetValue("$ MAX NODE"u8, out var updated) && updated.Length == store.WordSize).IsTrue();
        await Assert.That(ReadMaxNode(tree, stored: true)).IsEqualTo(max);

        // An id that already has records is skipped.
        store.GetNode(max + 3).SetValue([1]);
        await Assert.That(store.CreateNode().Id).IsEqualTo(max + 4);
    }

    [Test]
    public async Task DeleteNodeRemovesEveryRecord()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var store = idb.Netnodes;
        await Assert.That(store.TryGetNode("$ funcs", out var funcs)).IsTrue();
        await Assert.That(funcs.HasAnyRecord()).IsTrue();
        funcs.Delete();
        await Assert.That(funcs.HasAnyRecord()).IsFalse();
        await Assert.That(store.TryGetNodeId("$ funcs", out _)).IsFalse();
        foreach (var record in funcs.EnumerateAll())
            throw new InvalidOperationException(Encoding.ASCII.GetString(record.SubKey));
    }
}
