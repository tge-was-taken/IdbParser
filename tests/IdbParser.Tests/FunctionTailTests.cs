using IdbParser.Database;

namespace IdbParser.Tests;

public class FunctionTailTests
{
    public static IEnumerable<Func<string>> SampleNames() => Samples.All().Select<string, Func<string>>(n => () => n);

    [Test]
    [MethodDataSource(nameof(SampleNames))]
    public async Task IndexedTailsMatchScan(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var f = idb.Functions;
        if (!f.IsPresent)
            return;
        var starts = new List<(ulong Start, int Count)>();
        foreach (var fn in f)
            if (fn.TailCount > 0)
                starts.Add((fn.Start, fn.TailCount));
        foreach (var (start, count) in starts.Take(8))
        {
            var indexed = f.GetTails(start).Select(t => t.Start).ToArray();
            var scanned = f.ScanTails(start).Select(t => t.Start).ToArray();
            await Assert.That(string.Join(",", indexed.Order())).IsEqualTo(string.Join(",", scanned.Order()));
            await Assert.That(indexed.Length).IsEqualTo(count);
        }
    }
}
