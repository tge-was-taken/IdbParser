namespace IdbParser.Tests;

/// <summary>Async open and write match the sync paths; cancellation cleans up; progress is monotonic.</summary>
public class AsyncTests
{
    private const string V910Zstd = "Devil4.v910z.i64";
    private const string V6Uncompressed = "np_u.exe.i64";

    public static IEnumerable<string> AllSamples() => Samples.All();

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task AsyncWriteEqualsSync(string name)
    {
        string path = Samples.Get(name);
        using (var probe = IdbFile.Open(path))
        {
            if (probe.Header.Version is not (HeaderVersion.V6 or HeaderVersion.V910))
                return;
        }
        using var folder = new TempFolder();
        foreach (var options in GetOptionSets(path))
        {
            string syncPath = Path.Combine(folder.Path, "sync.i64");
            string asyncPath = Path.Combine(folder.Path, "async.i64");
            using (var idb = IdbFile.Open(path))
                IdbWriter.Write(idb, syncPath, options);
            using (var idb = await IdbFile.OpenAsync(path))
                await IdbWriter.WriteAsync(idb, asyncPath, options);
            await Assert.That(File.ReadAllBytes(asyncPath).AsSpan().SequenceEqual(File.ReadAllBytes(syncPath))).IsTrue();
        }
    }

    [Test]
    [Arguments(Samples.CtData)]
    [Arguments(Samples.NotepadZstd)]
    [Arguments(Samples.M507Snapshot)]
    public async Task StreamInputAndOutputEqualPathWrite(string name)
    {
        string path = Samples.Get(name);
        var options = new IdbWriteOptions { Reencode = true };
        using var folder = new TempFolder();
        string expectedPath = Path.Combine(folder.Path, "expected.i64");
        using (var idb = IdbFile.Open(path))
            IdbWriter.Write(idb, expectedPath, options);
        byte[] expected = File.ReadAllBytes(expectedPath);
        var openOptions = new IdbOpenOptions { TempDirectory = folder.Path };

        await using (var input = new NonSeekableStream(File.ReadAllBytes(path)))
        using (var idb = await IdbFile.OpenAsync(input, openOptions))
        {
            var seekable = new MemoryStream();
            await IdbWriter.WriteAsync(idb, seekable, options);
            await Assert.That(seekable.ToArray().AsSpan().SequenceEqual(expected)).IsTrue();
            var forward = new NonSeekableStream([]);
            await IdbWriter.WriteAsync(idb, forward, options);
            await Assert.That(forward.Written.AsSpan().SequenceEqual(expected)).IsTrue();
        }
        using (var input = new NonSeekableStream(File.ReadAllBytes(path)))
        using (var idb = IdbFile.Open(input, openOptions))
        {
            var forward = new NonSeekableStream([]);
            IdbWriter.Write(idb, forward, options);
            await Assert.That(forward.Written.AsSpan().SequenceEqual(expected)).IsTrue();
        }
        await using (var file = File.OpenRead(path))
        using (var idb = await IdbFile.OpenAsync(file))
        {
            var seekable = new MemoryStream();
            IdbWriter.Write(idb, seekable, options);
            await Assert.That(seekable.ToArray().AsSpan().SequenceEqual(expected)).IsTrue();
        }
        await Assert.That(Directory.EnumerateFileSystemEntries(folder.Path).Count()).IsEqualTo(1);
    }

    [Test]
    [Arguments(V910Zstd, false)]
    [Arguments(V910Zstd, true)]
    [Arguments(V6Uncompressed, false)]
    [Arguments(V6Uncompressed, true)]
    public async Task CancelledWriteLeavesNoFile(string name, bool isAsync)
    {
        string path = Samples.Get(name);
        using var folder = new TempFolder();
        string output = Path.Combine(folder.Path, "out.i64");
        using var cancel = new CancellationTokenSource();
        var progress = new CancelAt(IdbStage.Write, 0.5, cancel);
        var options = new IdbWriteOptions { Reencode = true, RebuildId0 = true };
        using var idb = IdbFile.Open(path, new IdbOpenOptions { TempDirectory = folder.Path });
        if (isAsync)
            await Assert.That(async () => await IdbWriter.WriteAsync(idb, output, options, progress, cancel.Token)).Throws<OperationCanceledException>();
        else
            await Assert.That(() => IdbWriter.Write(idb, output, options, progress, cancel.Token)).Throws<OperationCanceledException>();
        await Assert.That(progress.Fired).IsTrue();
        await Assert.That(Directory.EnumerateFileSystemEntries(folder.Path).Any()).IsFalse();

        // The database stays usable and a second write completes.
        IdbWriter.Write(idb, output, options);
        await Assert.That(File.Exists(output)).IsTrue();
    }

    // A cancelled decompression drops its temp file; the zstd stream restarts on the next load.
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CancelledLoadCleansUpAndRestarts(bool isAsync)
    {
        string path = Samples.Get(V910Zstd);
        using var folder = new TempFolder();
        var openOptions = new IdbOpenOptions { TempDirectory = folder.Path, InMemoryLimit = 1 << 16 };
        using var cancel = new CancellationTokenSource();
        var progress = new CancelAt(IdbStage.Decompress, 0.5, cancel);
        using var idb = IdbFile.Open(path, openOptions);
        if (isAsync)
            await Assert.That(async () => await idb.LoadSectionsAsync(progress, cancel.Token)).Throws<OperationCanceledException>();
        else
            await Assert.That(() => idb.LoadSections(progress, cancel.Token)).Throws<OperationCanceledException>();
        await Assert.That(progress.Fired).IsTrue();
        await Assert.That(Directory.EnumerateFileSystemEntries(folder.Path).Any()).IsFalse();

        if (isAsync)
            await idb.LoadSectionsAsync();
        else
            idb.LoadSections();
        var checksums = idb.VerifyChecksums();
        await Assert.That(checksums.All(r => r.Status == ChecksumStatus.Match)).IsTrue();
        using var reference = IdbFile.Open(path);
        foreach (var info in idb.Header.Sections.ToArray())
        {
            if (!info.IsPresent)
                continue;
            var a = idb.GetSection(info.Kind)!;
            var b = reference.GetSection(info.Kind)!;
            await Assert.That(a.Length).IsEqualTo(b.Length);
            await Assert.That(a.GetSpan(0, (int)a.Length).SequenceEqual(b.GetSpan(0, (int)b.Length))).IsTrue();
        }
    }

    [Test]
    [Arguments(V910Zstd)]
    [Arguments(V6Uncompressed)]
    [Arguments(Samples.NotepadZstd)]
    public async Task ProgressIsMonotonic(string name)
    {
        string path = Samples.Get(name);
        using var folder = new TempFolder();
        var options = new IdbWriteOptions { Reencode = true, RebuildId0 = true };

        var syncReports = new Recorder();
        using (var idb = IdbFile.Open(path, new IdbOpenOptions { InMemoryLimit = 1 << 16 }))
        {
            IdbWriter.Write(idb, Path.Combine(folder.Path, "sync.i64"), options, syncReports);
            idb.VerifyChecksums(syncReports);
            idb.Id0.ComputeStats(syncReports);
        }
        var asyncReports = new Recorder();
        using (var stream = new NonSeekableStream(File.ReadAllBytes(path)))
        using (var idb = await IdbFile.OpenAsync(stream, new IdbOpenOptions { InMemoryLimit = 1 << 16 }, asyncReports))
        {
            await IdbWriter.WriteAsync(idb, Path.Combine(folder.Path, "async.i64"), options, asyncReports);
            await idb.VerifyChecksumsAsync(asyncReports);
        }

        foreach (var reports in new[] { syncReports.Items, asyncReports.Items })
        {
            await Assert.That(reports.Count).IsGreaterThan(2);
            await Assert.That(CheckMonotonic(reports)).IsNull();
        }
        await Assert.That(syncReports.Items.Any(r => r.Stage == IdbStage.Write)).IsTrue();
        await Assert.That(asyncReports.Items.Any(r => r.Stage == IdbStage.Spool)).IsTrue();
    }

    private static IEnumerable<IdbWriteOptions> GetOptionSets(string path)
    {
        using var idb = IdbFile.Open(path);
        bool compressed = idb.Header.Version == HeaderVersion.V910
            ? idb.Header.StreamCompression != SectionCompression.None
            : idb.Header.Sections.ToArray().Any(s => s.IsPresent && s.Compression != SectionCompression.None);
        var flipped = compressed ? SectionCompression.None
            : idb.Header.Version == HeaderVersion.V910 ? SectionCompression.Zstd : SectionCompression.Zlib;
        return [new IdbWriteOptions { Reencode = true, Compression = flipped }, new IdbWriteOptions { RebuildId0 = true }];
    }

    // Each run of one stage only grows and ends at its total; stages follow enum order within one operation.
    private static string? CheckMonotonic(List<IdbProgress> reports)
    {
        for (int i = 1; i < reports.Count; i++)
        {
            var a = reports[i - 1];
            var b = reports[i];
            if (a.Stage == b.Stage && b.Completed < a.Completed && a.Completed != a.Total)
                return $"report {i}: {b} after {a}";
            if (a.Stage != b.Stage && a.Total >= 0 && a.Completed != a.Total)
                return $"report {i}: stage {a.Stage} left at {a.Completed} of {a.Total}";
        }
        var last = reports[^1];
        return last.Total >= 0 && last.Completed != last.Total ? $"last report {last} not at total" : null;
    }

    private sealed class Recorder : IProgress<IdbProgress>
    {
        public List<IdbProgress> Items { get; } = [];

        public void Report(IdbProgress value) => Items.Add(value);
    }

    private sealed class CancelAt(IdbStage stage, double share, CancellationTokenSource cancel) : IProgress<IdbProgress>
    {
        public bool Fired { get; private set; }

        public void Report(IdbProgress value)
        {
            if (value.Stage == stage && value.Total > 0 && value.Completed >= value.Total * share && !Fired)
            {
                Fired = true;
                cancel.Cancel();
            }
        }
    }

    /// <summary>Forward-only stream: reads from the given bytes, collects writes.</summary>
    private sealed class NonSeekableStream(byte[] source) : Stream
    {
        private readonly MemoryStream written = new();
        private int position;

        public byte[] Written => written.ToArray();

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            // Short reads, like a pipe.
            int n = Math.Min(Math.Min(count, source.Length - position), 100_000);
            Array.Copy(source, position, buffer, offset, n);
            position += n;
            return n;
        }

        public override void Write(byte[] buffer, int offset, int count) => written.Write(buffer, offset, count);

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private sealed class TempFolder : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("idbparser-async-").FullName;

        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}
