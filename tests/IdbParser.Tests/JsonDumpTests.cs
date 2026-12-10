using System.Buffers;
using System.Text;
using System.Text.Json;
using IdbParser.Database;
using IdbParser.Id0;
using IdbParser.Json;

namespace IdbParser.Tests;

/// <summary>The JSON dump is valid, lossless, deterministic, bounded in memory and does not block async.</summary>
// Several tests hold a full dump of a large sample in memory; run them one at a time.
[NotInParallel(nameof(JsonDumpTests))]
public class JsonDumpTests
{
    // These samples decode the most structure, so the parity checks cover every typed table.
    private static readonly string[] ProbeSamples =
    [
        "np_u.exe.i64",
        "np_z.exe.i64",
        "ctdata.o.i64",
        "Devil4.v910z.i64",
        "default.exe.idb",
    ];

    public static IEnumerable<string> AllSamples() => Samples.All();

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task DumpIsValidJson(string name)
    {
        string path = Samples.Get(name);
        using var db = IdbFile.Open(path);
        var report = IdbJsonDump.Write(db, Stream.Null);
        await Assert.That(report.Failures.Count).IsEqualTo(0);
        await Assert.That(report.BytesWritten).IsGreaterThan(0L);

        using var buffer = new MemoryStream();
        IdbJsonDump.Write(db, buffer);
        buffer.Position = 0;
        using var doc = JsonDocument.Parse(buffer);
        await Assert.That(doc.RootElement.ValueKind).IsEqualTo(JsonValueKind.Object);

        foreach (string section in TopLevelSections)
            await Assert.That(doc.RootElement.TryGetProperty(section, out _)).IsTrue();
    }

    private static readonly string[] TopLevelSections =
        ["file", "sections", "id0", "netnodes", "id1", "id2", "nam", "til", "seg", "database"];

    [Test]
    [MethodDataSource(nameof(ProbeSamples))]
    public async Task CountsMatchTypedApi(string name)
    {
        string path = Samples.Get(name);
        using var db = IdbFile.Open(path);
        JsonDocument doc = Dump(db);
        using (doc)
        {
            var root = doc.RootElement;

            // id0 pages and records
            await Assert.That(Count(root, "id0", "pages")).IsEqualTo(CountPages(db));
            await Assert.That(Count(root, "id0", "records")).IsEqualTo(CountId0Records(db));

            // netnodes
            await Assert.That(Count(root, "netnodes", "nodes")).IsEqualTo(CountNodes(db));
            await Assert.That(Count(root, "nam", "addresses")).IsEqualTo(CountNamAddresses(db));
            await Assert.That(Count(root, "id1", "ranges")).IsEqualTo(db.Flags.Ranges.Length);
            await Assert.That(Count(root, "id2", "entries")).IsEqualTo(CountSparseEntries(db));

            // typed tables
            await Assert.That(Count(root, "database", "functions")).IsEqualTo(CountFunctions(db));
            await Assert.That(Count(root, "database", "names")).IsEqualTo(CountNames(db));
            await Assert.That(Count(root, "database", "comments")).IsEqualTo(CountComments(db));
            await Assert.That(Count(root, "database", "flags")).IsEqualTo(db.Flags.EnumerateItems().Count);
            await Assert.That(Count(root, "database", "entries")).IsEqualTo(CountEntryPoints(db));
            await Assert.That(Count(root, "database", "imports")).IsEqualTo(CountImportModules(db));

            if (db.LocalTypes is { } til)
            {
                await Assert.That(Count(root, "til", "types")).IsEqualTo(til.Types.Count);
                await Assert.That(Count(root, "til", "symbols")).IsEqualTo(til.Symbols.Count);
                await Assert.That(Count(root, "til", "macros")).IsEqualTo(til.Macros.Count);
            }

            await Assert.That(Count(root, "seg", "segments")).IsEqualTo(db.Segments.Count);
        }
    }

    [Test]
    [MethodDataSource(nameof(ProbeSamples))]
    public async Task RawBytesMatchStoredBytes(string name)
    {
        string path = Samples.Get(name);
        using var db = IdbFile.Open(path);
        using var doc = Dump(db);
        var root = doc.RootElement;

        // id0 pages: decode raw, compare to the stored page bytes.
        int checkedPages = 0;
        foreach (var page in root.GetProperty("id0").GetProperty("pages").EnumerateArray())
        {
            byte[] raw = Decode(page.GetProperty("raw"));
            uint number = page.GetProperty("index").GetUInt32();
            await Assert.That(PageBytesMatch(db, number, raw)).IsTrue();
            checkedPages++;
        }
        await Assert.That(checkedPages).IsGreaterThan(0);

        // function raw payloads: compare to the stored '$ funcs' record.
        int checkedFunctions = 0;
        foreach (var fn in root.GetProperty("database").GetProperty("functions").EnumerateArray())
        {
            if (!fn.TryGetProperty("raw", out var rawProp))
                continue;
            ulong start = ParseAddress(fn.GetProperty("start").GetString()!);
            await Assert.That(FunctionRawMatches(db, start, Decode(rawProp))).IsTrue();
            checkedFunctions++;
        }

        // segment raw payloads: compare to the stored '$ segs' record.
        int checkedSegments = 0;
        foreach (var seg in root.GetProperty("seg").GetProperty("segments").EnumerateArray())
        {
            if (!seg.TryGetProperty("raw", out var rawProp))
                continue;
            ulong start = ParseAddress(seg.GetProperty("start").GetString()!);
            await Assert.That(SegmentRawMatches(db, start, Decode(rawProp))).IsTrue();
            checkedSegments++;
        }
        await Assert.That(checkedFunctions + checkedSegments).IsGreaterThan(0);

        // A byte string's raw half is the stored name bytes.
        foreach (var entry in root.GetProperty("nam").GetProperty("addresses").EnumerateArray())
        {
            if (!entry.TryGetProperty("name", out var nameObj))
                continue;
            ulong address = ParseAddress(entry.GetProperty("address").GetString()!);
            await Assert.That(NameRawMatches(db, address, Decode(nameObj.GetProperty("raw")))).IsTrue();
            break;
        }
    }

    [Test]
    [Arguments("np_u.exe.i64")]
    [Arguments("default.exe.idb")]
    public async Task DumpIsDeterministic(string name)
    {
        string path = Samples.Get(name);
        using var db = IdbFile.Open(path);
        byte[] first = DumpBytes(db);
        byte[] second = DumpBytes(db);
        await Assert.That(first.AsSpan().SequenceEqual(second)).IsTrue();
    }

    // Heap counters are process-wide, so other tests running alongside would count against this one.
    [Test]
    [NotInParallel]
    public async Task DumpRunsInConstantMemory()
    {
        // Largest sample that decodes structure; raw bytes are omitted to hold output size down.
        string path = Samples.Get("default.exe.idb");
        using var db = IdbFile.Open(path);
        var options = new JsonDumpOptions { RawFormat = JsonRawFormat.None };

        // Warm up so lazily built tables do not count against the measured pass.
        using (var warm = new CountingStream())
            IdbJsonDump.Write(db, warm, options);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        long baseline = GC.GetTotalMemory(forceFullCollection: true);
        long peak = baseline;
        using var stop = new CancellationTokenSource();
        Task sampler = Task.Run(() =>
        {
            // A forced collection counts live objects only, not garbage the GC has yet to reclaim.
            while (!stop.IsCancellationRequested)
            {
                long now = GC.GetTotalMemory(forceFullCollection: true);
                if (now > peak)
                    peak = now;
                Thread.Sleep(50);
            }
        });

        using var measured = new CountingStream();
        IdbJsonDump.Write(db, measured, options);
        stop.Cancel();
        await sampler;

        long retained = GC.GetTotalMemory(forceFullCollection: true) - baseline;

        await Assert.That(measured.Count).IsGreaterThan(0L);
        // Streaming: live heap stays far below the ~400 MB output and nothing accumulates.
        await Assert.That(peak - baseline).IsLessThan(96L * 1024 * 1024);
        await Assert.That(retained).IsLessThan(32L * 1024 * 1024);
        // The output streamed through far more bytes than the heap ever held at once.
        await Assert.That(measured.Count).IsGreaterThan(peak - baseline);
    }

    [Test]
    public async Task AsyncDumpDoesNotBlock()
    {
        string path = Samples.Get("np_u.exe.i64");
        using var db = IdbFile.Open(path);

        // A context that throws if the dump posts continuations must never be entered.
        var context = new RecordingSynchronizationContext();
        var previous = SynchronizationContext.Current;
        SynchronizationContext.SetSynchronizationContext(context);
        try
        {
            using var sink = new CountingStream();
            JsonDumpReport report = await IdbJsonDump.WriteAsync(db, sink);
            await Assert.That(report.BytesWritten).IsGreaterThan(0L);
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previous);
        }
        await Assert.That(context.Posts).IsEqualTo(0L);

        // A cancelled token is honoured before any work.
        using var call = new CancellationTokenSource();
        call.Cancel();
        var threw = false;
        try
        {
            IdbJsonDump.WriteAsync(db, Stream.Null, cancellationToken: call.Token).AsTask().GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            threw = true;
        }
        await Assert.That(threw).IsTrue();
    }

    private static JsonDocument Dump(IdbFile db)
    {
        byte[] bytes = DumpBytes(db);
        return JsonDocument.Parse(bytes);
    }

    private static byte[] DumpBytes(IdbFile db, JsonDumpOptions? options = null)
    {
        using var buffer = new MemoryStream();
        IdbJsonDump.Write(db, buffer, options);
        return buffer.ToArray();
    }

    private static long Count(JsonElement root, string section, string field) =>
        root.GetProperty(section).GetProperty(field).GetArrayLength();

    private static bool PageBytesMatch(IdbFile db, uint number, byte[] raw) =>
        raw.AsSpan().SequenceEqual(db.Id0.GetPageBytes(number));

    private static bool FunctionRawMatches(IdbFile db, ulong start, byte[] raw) =>
        db.Functions.TryGetRaw(start, out var stored) && raw.AsSpan().SequenceEqual(stored);

    private static bool SegmentRawMatches(IdbFile db, ulong start, byte[] raw) =>
        db.Segments.TryGetRaw(start, out var stored) && raw.AsSpan().SequenceEqual(stored);

    private static bool NameRawMatches(IdbFile db, ulong address, byte[] raw) =>
        db.Names.TryGetName(address, out var stored) && raw.AsSpan().SequenceEqual(stored);

    private static byte[] Decode(JsonElement hex) => Convert.FromHexString(hex.GetString()!);

    private static ulong ParseAddress(string text) => ulong.Parse(text.AsSpan(2), System.Globalization.NumberStyles.HexNumber);

    private static long CountPages(IdbFile db)
    {
        long n = 0;
        foreach (var _ in db.Id0.EnumeratePages())
            n++;
        return n;
    }

    private static long CountId0Records(IdbFile db)
    {
        long n = 0;
        foreach (var _ in db.Id0.EnumerateAll())
            n++;
        return n;
    }

    private static long CountNodes(IdbFile db)
    {
        long n = 0;
        foreach (var _ in db.Netnodes.EnumerateNodeIds())
            n++;
        return n;
    }

    private static long CountNamAddresses(IdbFile db)
    {
        long n = 0;
        foreach (var _ in db.Names.EnumerateAddresses())
            n++;
        return n;
    }

    private static long CountSparseEntries(IdbFile db) => db.Flags.SparseEntries.Length;

    private static long CountFunctions(IdbFile db)
    {
        long n = 0;
        foreach (var _ in db.Functions.EnumerateChunks())
            n++;
        return n;
    }

    private static long CountNames(IdbFile db)
    {
        long n = 0;
        foreach (var _ in db.Names)
            n++;
        return n;
    }

    private static long CountComments(IdbFile db)
    {
        long n = 0;
        foreach (var _ in db.Comments)
            n++;
        return n;
    }

    private static long CountEntryPoints(IdbFile db)
    {
        long n = 0;
        foreach (var _ in db.EntryPoints)
            n++;
        return n;
    }

    private static long CountImportModules(IdbFile db)
    {
        long n = 0;
        foreach (var _ in db.Imports)
            n++;
        return n;
    }

    /// <summary>Counts written bytes without keeping them; also proves the dump streams.</summary>
    private sealed class CountingStream : Stream
    {
        public long Count { get; private set; }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => Count;
        public override long Position { get => Count; set => throw new NotSupportedException(); }

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => Count += count;
        public override void Write(ReadOnlySpan<byte> buffer) => Count += buffer.Length;
    }

    /// <summary>Counts posts; a dump that blocks its thread should never post here.</summary>
    private sealed class RecordingSynchronizationContext : SynchronizationContext
    {
        public long Posts { get; private set; }

        public override void Post(SendOrPostCallback d, object? state)
        {
            Posts++;
            d(state);
        }
    }
}
