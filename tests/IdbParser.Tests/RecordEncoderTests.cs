using IdbParser.Database;
using IdbParser.Netnodes;
using IdbParser.Til;

namespace IdbParser.Tests;

/// <summary>Typed records decode and encode back to their stored bytes.</summary>
public class RecordEncoderTests
{
    private const int MaxValueLength = 1024;

    private static readonly string IdaTilFolder =
        Environment.GetEnvironmentVariable("IDBPARSER_IDA_TIL") ?? "/mnt/c/Program Files/IDA Professional 9.3/til";

    public static IEnumerable<string> AllSamples() => Samples.All();

    public static IEnumerable<string> StockTils() => TilLosslessTests.StockTils();

    [Test]
    public async Task PackedWriterUsesShortestForm() => await Assert.That(CheckPackedForms()).IsNull();

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task SegmentRecordsReencode(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        await Assert.That(CheckSegments(idb)).IsNull();
        await Assert.That(CheckSegmentStrings(idb)).IsNull();
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task FunctionRecordsReencode(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        await Assert.That(CheckFunctions(idb)).IsNull();
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task IdaInfoReencodes(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.Info.Packed is not IdaInfo info)
            return;
        idb.Netnodes.GetNode(idb.Info.RootNodeId).TryGetSupval(0x41B994, out var raw);
        var buffer = new byte[RecordWriter.GetMaxIdaInfoLength(info, idb.Header.WordSize)];
        int n = RecordWriter.WriteIdaInfo(info, idb.Header.WordSize, buffer);
        await Assert.That(buffer.AsSpan(0, n).SequenceEqual(raw)).IsTrue();
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task EntryAndImportValuesReencode(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var store = idb.Netnodes;
        await Assert.That(CheckValues(store, "$ entry points")).IsNull();
        await Assert.That(CheckValues(store, "$ imports")).IsNull();
        await Assert.That(CheckImportModules(idb)).IsNull();
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task SparseFlagEntriesReencode(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.GetSection(SectionKind.Id2) is not Section id2 || idb.Flags.Id2Layout is not Id2Layout layout)
            return;
        int word = idb.Header.WordSize;
        var stored = id2.AsSpan();
        Span<byte> buffer = stackalloc byte[RecordWriter.GetMaxSparseFlagsLength(word)];
        int offset = (int)GetEntriesOffset(stored, word);
        ulong previous = 0;
        int bad = 0;
        foreach (var e in idb.Flags.SparseEntries)
        {
            int n = RecordWriter.WriteSparseFlags(e, previous, word, buffer);
            if (!buffer[..n].SequenceEqual(stored.Slice(offset, n)))
                bad++;
            offset += n;
            previous = e.Start;
        }
        await Assert.That(bad).IsEqualTo(0);
        await Assert.That((long)offset + GetTerminatorLength(idb.Flags.SparseEntries, word)).IsEqualTo(layout.DecodedLength);
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task DatabaseTilEntriesReencode(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.LocalTypes is not TilFile til)
            return;
        await Assert.That(CheckTil(til)).IsNull();
    }

    [Test]
    [MethodDataSource(nameof(StockTils))]
    public async Task StockTilEntriesReencode(string relativePath)
    {
        string path = Path.Combine(IdaTilFolder, relativePath);
        if (!File.Exists(path))
            Skip.Test($"{path} not found");
        using var til = TilFile.Open(path);
        await Assert.That(CheckTil(til)).IsNull();
    }

    [Test]
    public async Task RecordEncodingAllocatesNothing()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var buffer = new byte[1 << 20];
        var tables = (idb.Segments, idb.Functions, idb.Flags, idb.LocalTypes!.Types, idb.Header.WordSize);
        EncodeAll(tables, buffer);
        long before = GC.GetAllocatedBytesForCurrentThread();
        long sum = EncodeAll(tables, buffer);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        await Assert.That(sum).IsGreaterThan(0L);
        await Assert.That(allocated).IsEqualTo(0L);
    }

    private static long EncodeAll((SegmentTable Segments, FunctionTable Functions, FlagTable Flags, TilBucket Types, int Word) idb, Span<byte> buffer)
    {
        int word = idb.Word;
        long sum = 0;
        var s = idb.Segments.GetEnumerator();
        while (s.MoveNext())
            sum += RecordWriter.WriteSegment(s.Current, word, buffer);
        var f = idb.Functions.EnumerateChunks();
        while (f.MoveNext())
            sum += RecordWriter.WriteFunctionChunk(f.Current, word, buffer);
        ulong previous = 0;
        foreach (var e in idb.Flags.SparseEntries)
        {
            sum += RecordWriter.WriteSparseFlags(e, previous, word, buffer);
            previous = e.Start;
        }
        foreach (var entry in idb.Types)
            sum += TilEntryWriter.WriteEntry(entry, idb.Types.HasWideOrdinals, buffer);
        return sum;
    }

    private static string? CheckPackedForms()
    {
        Span<byte> buffer = stackalloc byte[16];
        (uint Value, int Length)[] dds = [(0, 1), (0x7F, 1), (0x80, 2), (0x3FFF, 2), (0x4000, 4), (0x1FFF_FFFF, 4), (0x2000_0000, 5), (uint.MaxValue, 5)];
        foreach (var (value, length) in dds)
        {
            var w = new PackedWriter(buffer);
            w.WriteDd(value);
            if (w.Position != length || new PackedReader(w.Written).ReadDd() != value)
                return $"dd 0x{value:X}";
        }
        (ushort Value, int Length)[] dws = [(0, 1), (0x7F, 1), (0x80, 2), (0x3FFF, 2), (0x4000, 3), (ushort.MaxValue, 3)];
        foreach (var (value, length) in dws)
        {
            var w = new PackedWriter(buffer);
            w.WriteDw(value);
            if (w.Position != length || new PackedReader(w.Written).ReadDw() != value)
                return $"dw 0x{value:X}";
        }
        return null;
    }

    private static string? CheckImportModules(IdbFile idb)
    {
        foreach (var module in idb.Imports)
        {
            if (CheckValues(idb.Netnodes, idb.Netnodes.GetNode(module.Node)) is string problem)
                return problem;
        }
        return null;
    }

    private static string? CheckSegments(IdbFile idb)
    {
        int word = idb.Header.WordSize;
        Span<byte> buffer = stackalloc byte[RecordWriter.GetMaxSegmentLength(word)];
        var e = idb.Segments.GetEnumerator();
        while (e.MoveNext())
        {
            int n = RecordWriter.WriteSegment(e.Current, word, buffer);
            if (!buffer[..n].SequenceEqual(e.CurrentRaw))
                return $"segment 0x{e.Current.Start:X}: {Convert.ToHexString(buffer[..n])} != {Convert.ToHexString(e.CurrentRaw)}";
        }
        return null;
    }

    // '$ segstrings' S: dd first id, dd end id, then dd length + bytes per id.
    private static string? CheckSegmentStrings(IdbFile idb)
    {
        if (!idb.Netnodes.TryGetNode("$ segstrings", out var node))
            return null;
        Span<byte> buffer = stackalloc byte[MaxValueLength + 16];
        foreach (var record in node.EnumerateTag(NetnodeTag.Sup))
        {
            var r = new PackedReader(record.Value);
            var w = new PackedWriter(buffer);
            uint first = r.ReadDd();
            uint end = r.ReadDd();
            w.WriteDd(first);
            w.WriteDd(end);
            for (uint id = first; id < end && !r.IsAtEnd; id++)
            {
                uint length = r.ReadDd();
                w.WriteDd(length);
                w.WriteBytes(r.ReadBytes((int)length));
            }
            if (!r.IsAtEnd || !w.Written.SequenceEqual(record.Value))
                return $"segstrings record {record.Index}";
        }
        return null;
    }

    private static string? CheckFunctions(IdbFile idb)
    {
        int word = idb.Header.WordSize;
        Span<byte> buffer = stackalloc byte[RecordWriter.GetMaxFunctionChunkLength(word)];
        var e = idb.Functions.EnumerateChunks();
        while (e.MoveNext())
        {
            int n = RecordWriter.WriteFunctionChunk(e.Current, word, buffer);
            if (!buffer[..n].SequenceEqual(e.CurrentRaw))
                return $"chunk 0x{e.Current.Start:X}: {Convert.ToHexString(buffer[..n])} != {Convert.ToHexString(e.CurrentRaw)}";
        }
        return null;
    }

    private static string? CheckValues(NetnodeStore store, string nodeName) =>
        store.TryGetNode(nodeName, out var node) ? CheckValues(store, node) : null;

    // A records are little-endian words; S records are text with a NUL, F records text without.
    private static string? CheckValues(NetnodeStore store, Netnode node)
    {
        Span<byte> buffer = stackalloc byte[MaxValueLength + 1];
        foreach (var record in node.EnumerateAll())
        {
            if (!record.HasIndex)
                continue;
            int n;
            if (record.Tag == NetnodeTag.Alt)
                n = RecordWriter.WriteAltval(NetnodeKey.ReadLittleEndian(record.Value), store.WordSize, buffer);
            else if (record.Tag is NetnodeTag.Sup || record.Tag == EntryPointTable.ForwarderTag)
                n = RecordWriter.WriteText(TrimText(record.Value), record.Tag == NetnodeTag.Sup, buffer);
            else
                continue;
            if (!buffer[..n].SequenceEqual(record.Value))
                return $"{node} {(char)record.Tag} {record.Index:X}: {Convert.ToHexString(buffer[..n])} != {Convert.ToHexString(record.Value)}";
        }
        return null;
    }

    private static ReadOnlySpan<byte> TrimText(ReadOnlySpan<byte> value)
    {
        int end = value.IndexOf((byte)0);
        return end >= 0 ? value[..end] : value;
    }

    private static long GetEntriesOffset(ReadOnlySpan<byte> id2, int word)
    {
        const int magicLength = 9;
        var r = new PackedReader(id2[magicLength..]);
        for (int list = 0; list < 2; list++)
        {
            uint n = r.ReadDd();
            for (uint i = 0; i < n; i++)
            {
                r.ReadEa(word);
                r.ReadEa(word);
            }
        }
        return magicLength + r.Position;
    }

    private static int GetTerminatorLength(ReadOnlySpan<SparseFlags> entries, int word)
    {
        ulong mask = word == 8 ? ulong.MaxValue : uint.MaxValue;
        ulong last = entries.IsEmpty ? 0 : entries[^1].Start;
        Span<byte> buffer = stackalloc byte[PackedWriter.MaxDqLength];
        var w = new PackedWriter(buffer);
        w.WriteEa((mask - last) & mask, word);
        return w.Position;
    }

    private static string? CheckTil(TilFile til)
    {
        var buffer = new byte[1 << 16];
        foreach (var bucket in new[] { til.Symbols, til.Types })
        {
            for (int i = 0; i < bucket.Count; i++)
            {
                var entry = bucket[i];
                int length = TilEntryWriter.GetEntryLength(entry, bucket.HasWideOrdinals);
                if (length > buffer.Length)
                    buffer = new byte[length];
                int n = TilEntryWriter.WriteEntry(entry, bucket.HasWideOrdinals, buffer);
                if (!buffer.AsSpan(0, n).SequenceEqual(entry.Raw))
                    return $"entry {entry.GetName()}";
            }
        }
        var macros = til.Macros.Bytes;
        int pos = 0;
        for (int i = 0; i < til.Macros.Count; i++)
        {
            var macro = til.Macros.GetMacro(i);
            int n = TilEntryWriter.WriteMacro(macro, buffer);
            if (pos + n > macros.Length || !buffer.AsSpan(0, n).SequenceEqual(macros.Slice(pos, n)))
                return $"macro {macro.GetName()}";
            pos += n;
        }
        return pos == macros.Length ? null : $"macros cover {pos} of {macros.Length} bytes";
    }
}
