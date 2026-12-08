using BenchmarkDotNet.Attributes;
using IdbParser;
using IdbParser.Netnodes;

[MemoryDiagnoser]
public class ReadBenchmarks
{
    private IdbFile file = null!;
    private byte[][] keys = [];
    private (ulong Node, NetnodeTag Tag, ulong Index)[] supvals = [];

    [Params("np_u.exe.i64", "default.exe.idb")]
    public string Sample { get; set; } = "";

    [GlobalSetup]
    public void Setup()
    {
        file = IdbFile.Open(Samples.Get(Sample));
        int wordSize = file.Netnodes.WordSize;
        var keyList = new List<byte[]>();
        var supvalList = new List<(ulong, NetnodeTag, ulong)>();
        long n = 0;
        foreach (var record in file.Id0.EnumerateAll())
        {
            if (n++ % 37 != 0)
                continue;
            keyList.Add(record.Key.ToArray());
            if (NetnodeKey.TryParse(record.Key, wordSize, out ulong node, out var tag, out var rest) && rest.Length == wordSize)
                supvalList.Add((node, tag, NetnodeKey.ReadWord(rest, wordSize)));
        }
        keys = [.. keyList];
        supvals = [.. supvalList];
        _ = file.LocalTypes;
    }

    [GlobalCleanup]
    public void Cleanup() => file.Dispose();

    [Benchmark]
    public long Open()
    {
        using var opened = IdbFile.Open(Samples.Get(Sample));
        return opened.Id0.RecordCount;
    }

    [Benchmark]
    public long Walk()
    {
        long sum = 0;
        foreach (var record in file.Id0.EnumerateAll())
            sum += record.Key.Length + record.Value.Length;
        return sum;
    }

    [Benchmark]
    public long Lookup()
    {
        long sum = 0;
        var tree = file.Id0;
        foreach (byte[] key in keys)
        {
            if (tree.TryGetValue(key, out var value))
                sum += value.Length;
        }
        return sum;
    }

    [Benchmark]
    public long Seek()
    {
        long sum = 0;
        var cursor = file.Id0.CreateCursor();
        foreach (byte[] key in keys)
        {
            if (cursor.Seek(key))
                sum += cursor.Value.Length;
        }
        return sum;
    }

    [Benchmark]
    public long NetnodeReads()
    {
        long sum = 0;
        var store = file.Netnodes;
        foreach (var (node, tag, index) in supvals)
        {
            if (store.GetNode(node).TryGetSupval(index, out var value, tag))
                sum += value.Length;
        }
        return sum;
    }

    [Benchmark]
    public long NodeIds()
    {
        long count = 0;
        foreach (ulong _ in file.Netnodes.EnumerateNodeIds())
            count++;
        return count;
    }

    [Benchmark]
    public long Segments()
    {
        long sum = 0;
        foreach (var segment in file.Segments)
            sum += (long)(segment.End - segment.Start);
        return sum;
    }

    [Benchmark]
    public long Functions()
    {
        long sum = 0;
        foreach (var function in file.Functions)
            sum += (long)function.Start;
        return sum;
    }

    [Benchmark]
    public long Names()
    {
        long count = 0;
        foreach (var _ in file.Names)
            count++;
        return count;
    }

    [Benchmark]
    public long TilDecode()
    {
        var til = file.LocalTypes;
        if (til is null)
            return 0;
        long count = 0;
        for (int i = 0; i < til.Types.Count; i++)
        {
            _ = til.Decode(til.Types[i]);
            count++;
        }
        return count;
    }
}
