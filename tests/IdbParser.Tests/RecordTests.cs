using IdbParser.Database;
using IdbParser.Netnodes;

namespace IdbParser.Tests;

/// <summary>Typed netnode records decode every stored byte.</summary>
public class RecordTests
{
    public static IEnumerable<string> AllSamples() => Samples.All();

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task SegmentRecordsDecodeFully(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        int parsed = 0, partial = 0;
        var e = idb.Segments.GetEnumerator();
        while (e.MoveNext())
        {
            parsed++;
            if (e.Current.DecodedLength != e.CurrentRaw.Length)
                partial++;
        }
        await Assert.That(partial).IsEqualTo(0);
        await Assert.That(parsed).IsEqualTo(CountIndexedSupvals(idb.Netnodes, "$ segs"));
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task FunctionRecordsDecodeFully(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        int parsed = 0, partial = 0;
        var e = idb.Functions.EnumerateChunks();
        while (e.MoveNext())
        {
            parsed++;
            var chunk = e.Current;
            if (chunk.DecodedLength != e.CurrentRaw.Length)
                partial++;
        }
        await Assert.That(partial).IsEqualTo(0);
        await Assert.That(parsed).IsEqualTo(CountIndexedSupvals(idb.Netnodes, "$ funcs"));
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task IdaInfoDecodesFully(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.Info.Packed is not IdaInfo info)
            return;
        await Assert.That(info.DecodedLength).IsEqualTo(info.Length);
        await Assert.That(info.Compiler).IsNotNull();
        await Assert.That(info.MinEa).IsEqualTo(idb.Info.MinEa!.Value);
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task EntryOrderMatchesEntries(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var keys = new HashSet<ulong>();
        int entries = 0;
        foreach (var entry in idb.EntryPoints)
        {
            entries++;
            keys.Add(entry.Ordinal);
        }
        ulong expected = 1;
        bool inEntries = true;
        foreach (var order in idb.EntryPoints.EnumerateOrder())
        {
            inEntries &= order.Position == expected++ && keys.Contains(order.Key);
        }
        await Assert.That(inEntries).IsTrue();
        await Assert.That(expected - 1).IsEqualTo((ulong)entries);
        if (idb.EntryPoints.StoredCount is ulong count)
            await Assert.That(count).IsEqualTo((ulong)entries);
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task ImportCountMatchesModules(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        int modules = 0;
        foreach (var _ in idb.Imports)
            modules++;
        await Assert.That(idb.Imports.StoredCount ?? 0UL).IsEqualTo((ulong)modules);
    }

    [Test]
    public async Task FrameRawKeepsHighBit()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        int self = 0, total = 0, wrong = 0;
        foreach (var chunk in idb.Functions)
        {
            total++;
            if (chunk.FrameRaw == (chunk.Start | 1UL << 56))
            {
                self++;
                if (chunk.FrameNode != chunk.Start)
                    wrong++;
            }
        }
        await Assert.That(wrong).IsEqualTo(0);
        await Assert.That(total).IsGreaterThan(0);
        await Assert.That(self).IsGreaterThan(0);
    }

    [Test]
    public async Task RecordEnumerationAllocatesNothing()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var segments = idb.Segments;
        var functions = idb.Functions;
        Scan(segments, functions);
        long before = GC.GetAllocatedBytesForCurrentThread();
        long sum = Scan(segments, functions);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        await Assert.That(sum).IsGreaterThan(0L);
        await Assert.That(allocated).IsEqualTo(0L);
    }

    private static long Scan(SegmentTable segments, FunctionTable functions)
    {
        long sum = 0;
        var s = segments.GetEnumerator();
        while (s.MoveNext())
            sum += s.Current.DecodedLength + s.CurrentRaw.Length + (long)s.Current.DefaultRegisters[0];
        var f = functions.EnumerateChunks();
        while (f.MoveNext())
            sum += f.Current.DecodedLength + f.CurrentRaw.Length + f.Current.PointCount;
        return sum;
    }

    private static int CountIndexedSupvals(NetnodeStore store, string nodeName)
    {
        if (!store.TryGetNode(nodeName, out var node))
            return 0;
        int count = 0;
        foreach (var record in node.EnumerateTag(NetnodeTag.Sup))
        {
            if (record.HasIndex)
                count++;
        }
        return count;
    }
}
