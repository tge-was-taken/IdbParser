using IdbParser.Id0;

namespace IdbParser.Tests;

public class BTreeTests
{
    // Record counts the spec marks verified: np_u 78,717, ctdata 1,051, Devil4 3,307,881, default.exe 6,005,172.
    [Test]
    [Arguments(Samples.CtData, 1051L)]
    [Arguments(Samples.NotepadZstd, 78717L)]
    [Arguments("np_u.exe.i64", 78717L)]
    [Arguments("Devil4.elf.i64", 3307881L)]
    [Arguments("default.exe.idb", 6005172L)]
    public async Task WalkCountsSpecRecords(string name, long expected)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var (count, disorder) = WalkForward(idb.Id0);
        await Assert.That(count).IsEqualTo(expected);
        await Assert.That(disorder).IsEqualTo(0L);
        await Assert.That((long)idb.Id0.RecordCount).IsEqualTo(expected);
        await Assert.That(idb.Id0.ComputeStats().Records).IsEqualTo(expected);
    }

    [Test]
    [Arguments(Samples.M507Snapshot)]
    [Arguments("SLUS_200.62.noreloc.i64")]
    [Arguments("kernel32-v5.0.idb")]
    [Arguments("kernel32-v6.3.idb")]
    [Arguments("kernel32-v6.4.i64")]
    [Arguments("kernel32-v6.5.idb")]
    [Arguments("kernel32-v6.6-migr-v9.1.i64")]
    [Arguments("kernel32-v7.6.idb")]
    public async Task WalkMatchesHeaderCount(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var (count, disorder) = WalkForward(idb.Id0);
        await Assert.That(count).IsEqualTo((long)idb.Id0.RecordCount);
        await Assert.That(disorder).IsEqualTo(0L);
    }

    [Test]
    [Arguments(Samples.CtData)]
    [Arguments(Samples.NotepadZstd)]
    [Arguments("kernel32-v5.0.idb")]
    [Arguments("kernel32-v6.5.i64")]
    [Arguments("SLUS_200.62.noreloc.i64")]
    public async Task BackwardWalkMirrorsForward(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var forward = RecordHashes(idb.Id0, backward: false);
        var backward = RecordHashes(idb.Id0, backward: true);
        backward.Reverse();
        await Assert.That(backward.Count).IsEqualTo(forward.Count);
        await Assert.That(backward.SequenceEqual(forward)).IsTrue();
    }

    [Test]
    [Arguments(Samples.CtData, 1)]
    [Arguments(Samples.NotepadZstd, 1)]
    [Arguments("kernel32-v5.0.idb", 3)]
    [Arguments("kernel32-v6.5.i64", 3)]
    [Arguments("SLUS_200.62.noreloc.i64", 11)]
    public async Task SeekFindsKeysAndNeighbours(string name, int stride)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        string? failure = CheckSeeks(idb.Id0, stride);
        await Assert.That(failure).IsNull();
    }

    // Probes next to stored keys (shorter, next byte up, 0xFF appended) land on the lower bound found by
    // binary search over the sorted key list, for lookups and for forward seeks from the previous probe.
    [Test]
    [Arguments(Samples.CtData, 1)]
    [Arguments("np_u.exe.i64", 3)]
    [Arguments("kernel32-v5.0.idb", 1)]
    [Arguments("default.exe.idb", 97)]
    public async Task SeekProbesMatchSortedKeys(string name, int stride)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        string? failure = CheckProbes(idb.Id0, stride);
        await Assert.That(failure).IsNull();
    }

    // Released pages are mapped again on access: records and spans taken before a release stay readable.
    [Test]
    [Arguments(Samples.CtData)]
    [Arguments("np_u.exe.i64")]
    [Arguments(Samples.NotepadZstd)]
    public async Task ReleasingPagesKeepsRecords(string name)
    {
        using var normal = IdbFile.Open(Samples.Get(name));
        using var releasing = IdbFile.Open(Samples.Get(name), new IdbOpenOptions { PageReleaseInterval = 1 });
        bool spanKept = ReadAcrossRelease(releasing.Id0);
        var expected = RecordHashes(normal.Id0, backward: false);
        var actual = RecordHashes(releasing.Id0, backward: false);
        await Assert.That(actual.SequenceEqual(expected)).IsTrue();
        await Assert.That(spanKept).IsTrue();
        await Assert.That(CheckProbes(releasing.Id0, 7)).IsNull();
    }

    [Test]
    public async Task SeekOutsideKeyRange()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var tree = idb.Id0;
        var cursor = tree.CreateCursor();
        await Assert.That(cursor.Seek([], SeekMode.LessOrEqual)).IsFalse();
        await Assert.That(cursor.Seek([], SeekMode.Less)).IsFalse();
        await Assert.That(cursor.Seek([], SeekMode.GreaterOrEqual)).IsTrue();
        byte[] high = [0xFF, 0xFF, 0xFF, 0xFF];
        await Assert.That(cursor.Seek(high, SeekMode.GreaterOrEqual)).IsFalse();
        await Assert.That(cursor.Seek(high, SeekMode.Equal)).IsFalse();
        await Assert.That(cursor.IsValid).IsFalse();
        await Assert.That(cursor.Seek(high, SeekMode.Less)).IsTrue();
        await Assert.That(tree.TryGetValue(high, out _)).IsFalse();
        await Assert.That(cursor.MoveFirst()).IsTrue();
        await Assert.That(cursor.MovePrev()).IsFalse();
        await Assert.That(cursor.MoveLast()).IsTrue();
        await Assert.That(cursor.MoveNext()).IsFalse();
    }

    [Test]
    [Arguments(Samples.NotepadZstd)]
    [Arguments("kernel32-v5.0.idb")]
    public async Task PrefixAndRangeScansMatchWalk(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var (prefixCount, walkCount) = CountPrefix(idb.Id0, "N"u8.ToArray());
        await Assert.That(prefixCount).IsGreaterThan(0L);
        await Assert.That(prefixCount).IsEqualTo(walkCount);
        await Assert.That(CheckRange(idb.Id0)).IsNull();
    }

    [Test]
    public async Task ScanAllocatesNothingPerRecord()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var tree = idb.Id0;
        WalkForward(tree);
        CountAll(tree);
        long before = GC.GetAllocatedBytesForCurrentThread();
        long count = CountAll(tree);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        await Assert.That(count).IsEqualTo(78717L);
        await Assert.That(allocated).IsLessThan(1024L);
    }

    private static long CountAll(BTree tree)
    {
        long count = 0;
        foreach (var record in tree.EnumerateAll())
        {
            if (record.Key.Length > 0)
                count++;
        }
        return count;
    }

    private static (long Count, long Disorder) WalkForward(BTree tree)
    {
        var cursor = tree.CreateCursor();
        var previous = new byte[BTree.MaxKeyLength];
        int previousLength = -1;
        long count = 0, disorder = 0;
        for (bool ok = cursor.MoveFirst(); ok; ok = cursor.MoveNext())
        {
            var key = cursor.Key;
            if (previousLength >= 0 && key.SequenceCompareTo(previous.AsSpan(0, previousLength)) <= 0)
                disorder++;
            key.CopyTo(previous);
            previousLength = key.Length;
            count++;
        }
        return (count, disorder);
    }

    private static List<ulong> RecordHashes(BTree tree, bool backward)
    {
        var result = new List<ulong>((int)tree.RecordCount);
        var cursor = tree.CreateCursor();
        for (bool ok = backward ? cursor.MoveLast() : cursor.MoveFirst(); ok; ok = backward ? cursor.MovePrev() : cursor.MoveNext())
            result.Add(Fnv(cursor.Key, Fnv(cursor.Value, 0xcbf29ce484222325)));
        return result;
    }

    private static ulong Fnv(ReadOnlySpan<byte> data, ulong hash)
    {
        foreach (byte b in data)
            hash = (hash ^ b) * 0x100000001b3;
        return hash ^ (ulong)data.Length;
    }

    private static List<byte[]> AllKeys(BTree tree)
    {
        var keys = new List<byte[]>((int)tree.RecordCount);
        foreach (var record in tree.EnumerateAll())
            keys.Add(record.Key.ToArray());
        return keys;
    }

    private static string? CheckSeeks(BTree tree, int stride)
    {
        var keys = AllKeys(tree);
        var cursor = tree.CreateCursor();
        for (int i = 0; i < keys.Count; i += stride)
        {
            byte[] key = keys[i];
            byte[]? next = i + 1 < keys.Count ? keys[i + 1] : null;
            byte[]? prev = i > 0 ? keys[i - 1] : null;
            string at = $"key {i} {Convert.ToHexString(key)}";

            if (!tree.TryGetValue(key, out var value))
                return $"{at}: TryGetValue missed";
            if (!cursor.Seek(key, SeekMode.Equal) || !cursor.Key.SequenceEqual(key) || !cursor.Value.SequenceEqual(value))
                return $"{at}: Seek Equal";
            if (!Expect(cursor, cursor.Seek(key, SeekMode.GreaterOrEqual), key) || !Expect(cursor, cursor.Seek(key, SeekMode.LessOrEqual), key))
                return $"{at}: Seek GE/LE";
            if (!Expect(cursor, cursor.Seek(key, SeekMode.Greater), next))
                return $"{at}: Seek Greater";
            if (!Expect(cursor, cursor.Seek(key, SeekMode.Less), prev))
                return $"{at}: Seek Less";

            byte[] between = [.. key, 0];
            bool nextIsBetween = next is not null && next.AsSpan().SequenceEqual(between);
            if (!nextIsBetween)
            {
                if (tree.TryGetValue(between, out _) || cursor.Seek(between, SeekMode.Equal))
                    return $"{at}: found key + 00";
                if (!Expect(cursor, cursor.Seek(between, SeekMode.GreaterOrEqual), next))
                    return $"{at}: Seek GE key + 00";
                if (!Expect(cursor, cursor.Seek(between, SeekMode.LessOrEqual), key))
                    return $"{at}: Seek LE key + 00";
            }

            // Step around the position found by Seek.
            cursor.Seek(key, SeekMode.Equal);
            if (!Expect(cursor, cursor.MovePrev(), prev))
                return $"{at}: MovePrev after Seek";
            if (prev is not null && !Expect(cursor, cursor.MoveNext(), key))
                return $"{at}: MoveNext back";
            cursor.Seek(key, SeekMode.Equal);
            if (!Expect(cursor, cursor.MoveNext(), next))
                return $"{at}: MoveNext after Seek";
            if (next is not null && !Expect(cursor, cursor.MovePrev(), key))
                return $"{at}: MovePrev back";
        }
        return null;
    }

    private static bool ReadAcrossRelease(BTree tree)
    {
        var records = tree.EnumerateAll();
        records.MoveNext();
        var value = records.Current.Value;
        byte[] copy = value.ToArray();
        while (records.MoveNext())
        {
        }
        return value.SequenceEqual(copy);
    }

    private static string? CheckProbes(BTree tree, int stride)
    {
        var keys = AllKeys(tree);
        var comparer = Comparer<byte[]>.Create((a, b) => a.AsSpan().SequenceCompareTo(b));
        var cursor = tree.CreateCursor();
        var forward = tree.CreateCursor();
        for (int i = 0; i < keys.Count; i += stride)
        {
            byte[] key = keys[i];
            List<byte[]> probes = [key, [.. key, 0xFF]];
            if (key.Length > 0)
                probes.Add(key[..^1]);
            if (key.Length > 0 && key[^1] < 0xFF)
                probes.Add([.. key[..^1], (byte)(key[^1] + 1)]);
            foreach (byte[] probe in probes)
            {
                int index = keys.BinarySearch(probe, comparer);
                bool exact = index >= 0;
                if (index < 0)
                    index = ~index;
                byte[]? expected = index < keys.Count ? keys[index] : null;
                string at = $"probe {Convert.ToHexString(probe)}";
                if (tree.TryGetValue(probe, out _) != exact)
                    return $"{at}: TryGetValue";
                if (!Expect(cursor, cursor.Seek(probe), expected))
                    return $"{at}: Seek";
                if (probe.AsSpan().SequenceCompareTo(key) >= 0 && !Expect(forward, forward.SeekForward(probe), expected))
                    return $"{at}: SeekForward";
            }
        }
        return null;
    }

    private static bool Expect(BTreeCursor cursor, bool found, byte[]? expected) =>
        expected is null ? !found && !cursor.IsValid : found && cursor.Key.SequenceEqual(expected);

    private static (long Prefix, long Walk) CountPrefix(BTree tree, byte[] prefix)
    {
        long prefixCount = 0, walkCount = 0;
        foreach (var record in tree.EnumeratePrefix(prefix))
        {
            if (!record.Key.StartsWith(prefix))
                return (-1, 0);
            prefixCount++;
        }
        foreach (var record in tree.EnumerateAll())
        {
            if (record.Key.StartsWith(prefix))
                walkCount++;
        }
        return (prefixCount, walkCount);
    }

    private static string? CheckRange(BTree tree)
    {
        var keys = AllKeys(tree);
        int from = keys.Count / 3, to = keys.Count / 3 * 2;
        int n = 0;
        foreach (var record in tree.EnumerateRange(keys[from], keys[to]))
        {
            if (!record.Key.SequenceEqual(keys[from + n]))
                return $"range record {n} differs";
            n++;
        }
        return n == to - from ? null : $"range gave {n} records, expected {to - from}";
    }
}
