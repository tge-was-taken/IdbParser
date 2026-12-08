using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.IO.Hashing;
using IdbParser.Database;
using IdbParser.Id0;
using IdbParser.Til;

namespace IdbParser;

public sealed record IdbWriteOptions
{
    /// <summary>
    /// Output compression: None or Zlib per section for v6, None or Zstd for the v910 stream. Null
    /// keeps the input's.
    /// </summary>
    public SectionCompression? Compression { get; init; }

    /// <summary>Encode every section from the decoded tables instead of copying its bytes.</summary>
    public bool Reencode { get; init; }

    /// <summary>
    /// Write ID0 as a new packed B-tree from the merged records. Always done when the ID0 overlay
    /// has changes.
    /// </summary>
    public bool RebuildId0 { get; init; }

    /// <summary>zlib level for v6 sections.</summary>
    public int ZlibLevel { get; init; } = 6;

    /// <summary>zstd level for the v910 stream.</summary>
    public int ZstdLevel { get; init; } = 3;
}

/// <summary>
/// Writes a database in its input's header version (v6 or v910; spec: Container). The input is only
/// read. A path output goes to a temporary file in the output folder that replaces the output path
/// when complete; a cancelled or failed write leaves no file behind. The sync and async methods run
/// the same steps and differ only in how buffered output reaches the file.
/// </summary>
public static class IdbWriter
{
    private const int CopyChunk = 1 << 20;
    private const int FlagChunk = 1 << 18;
    private const int NameChunk = 1 << 16;
    private const int SparseChunk = 1 << 14;
    private const int V6SectionHeaderLength = 9;

    private static readonly SectionKind[] V6Order = [SectionKind.Id0, SectionKind.Id1, SectionKind.Nam, SectionKind.Seg, SectionKind.Til, SectionKind.Id2];

    private static readonly string[] UnpackedExtensions = [".id0", ".id1", ".id2", ".nam", ".til"];

    public static void Write(IdbFile input, string outputPath, IdbWriteOptions? options = null, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        options ??= new IdbWriteOptions();
        Check(input, outputPath, options);
        input.LoadSections(GetDecodedSections(input, options), progress, cancellationToken);
        string fullPath = Path.GetFullPath(outputPath);
        string temp = GetTempPath(fullPath);
        try
        {
            using (var handle = File.OpenHandle(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            using (var output = new FileOutput(handle))
            {
                Run(input, output, options, progress, cancellationToken);
                RandomAccess.FlushToDisk(handle);
            }
            File.Move(temp, fullPath, overwrite: true);
        }
        catch
        {
            File.Delete(temp);
            throw;
        }
    }

    public static async Task WriteAsync(IdbFile input, string outputPath, IdbWriteOptions? options = null, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        options ??= new IdbWriteOptions();
        Check(input, outputPath, options);
        await input.LoadSectionsAsync(GetDecodedSections(input, options), progress, cancellationToken).ConfigureAwait(false);
        string fullPath = Path.GetFullPath(outputPath);
        string temp = GetTempPath(fullPath);
        try
        {
            using (var handle = File.OpenHandle(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, FileOptions.Asynchronous))
            using (var output = new FileOutput(handle))
            {
                await RunAsync(input, output, options, progress, cancellationToken).ConfigureAwait(false);
                RandomAccess.FlushToDisk(handle);
            }
            File.Move(temp, fullPath, overwrite: true);
        }
        catch
        {
            File.Delete(temp);
            throw;
        }
    }

    /// <summary>
    /// Writes to <paramref name="output"/> from its current position. A non-seekable stream gets the
    /// bytes after the whole database is written to a temporary file. Bytes already written to the
    /// stream stay there when the write fails or is cancelled.
    /// </summary>
    public static void Write(IdbFile input, Stream output, IdbWriteOptions? options = null, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        options ??= new IdbWriteOptions();
        Check(input, null, options);
        input.LoadSections(GetDecodedSections(input, options), progress, cancellationToken);
        if (output.CanSeek)
        {
            using var direct = new FileOutput(output);
            Run(input, direct, options, progress, cancellationToken);
            output.Flush();
            return;
        }
        using var handle = OpenTempFile(FileOptions.None);
        using (var spooled = new FileOutput(handle))
            Run(input, spooled, options, progress, cancellationToken);
        var buffer = ArrayPool<byte>.Shared.Rent(CopyChunk);
        try
        {
            long length = RandomAccess.GetLength(handle);
            for (long done = 0; done < length;)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int n = RandomAccess.Read(handle, buffer.AsSpan(0, (int)Math.Min(CopyChunk, length - done)), done);
                output.Write(buffer, 0, n);
                done += n;
            }
            output.Flush();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <inheritdoc cref="Write(IdbFile, Stream, IdbWriteOptions?, IProgress{IdbProgress}?, CancellationToken)"/>
    public static async Task WriteAsync(IdbFile input, Stream output, IdbWriteOptions? options = null, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        options ??= new IdbWriteOptions();
        Check(input, null, options);
        await input.LoadSectionsAsync(GetDecodedSections(input, options), progress, cancellationToken).ConfigureAwait(false);
        if (output.CanSeek)
        {
            using var direct = new FileOutput(output);
            await RunAsync(input, direct, options, progress, cancellationToken).ConfigureAwait(false);
            await output.FlushAsync(cancellationToken).ConfigureAwait(false);
            return;
        }
        using var handle = OpenTempFile(FileOptions.Asynchronous);
        using (var spooled = new FileOutput(handle))
            await RunAsync(input, spooled, options, progress, cancellationToken).ConfigureAwait(false);
        var buffer = ArrayPool<byte>.Shared.Rent(CopyChunk);
        try
        {
            long length = RandomAccess.GetLength(handle);
            for (long done = 0; done < length;)
            {
                int n = await RandomAccess.ReadAsync(handle, buffer.AsMemory(0, (int)Math.Min(CopyChunk, length - done)), done, cancellationToken).ConfigureAwait(false);
                await output.WriteAsync(buffer.AsMemory(0, n), cancellationToken).ConfigureAwait(false);
                done += n;
            }
            await output.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static void Check(IdbFile input, string? outputPath, IdbWriteOptions options)
    {
        var header = input.Header;
        if (header.Version is not (HeaderVersion.V6 or HeaderVersion.V910))
            throw new NotSupportedException($"writing header version {(ushort)header.Version} is not supported; only v6 and v910");
        var compression = options.Compression;
        if (compression is SectionCompression c && !IsAllowed(header.Version, c))
            throw new NotSupportedException($"{c} compression is not available for header version {(ushort)header.Version}");
        if (outputPath is not null && FileIdentity.IsSameFile(input.Path, outputPath))
            throw new IOException($"output {outputPath} is the input file");
        if (input.IsSpooled)
            return;
        foreach (string extension in UnpackedExtensions)
        {
            string unpacked = Path.ChangeExtension(input.Path, extension);
            if (File.Exists(unpacked))
                throw new IOException($"{unpacked} exists: the database is open in IDA or was not closed cleanly");
        }
    }

    private static string GetTempPath(string fullPath) =>
        Path.Combine(Path.GetDirectoryName(fullPath)!, $"{Path.GetFileName(fullPath)}.tmp-{Guid.NewGuid():N}");

    private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenTempFile(FileOptions options) => File.OpenHandle(
        Path.Combine(Path.GetTempPath(), $"idbparser-{Environment.ProcessId}-{Guid.NewGuid():N}.out"),
        FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, options | FileOptions.DeleteOnClose);

    private static void Run(IdbFile input, FileOutput output, IdbWriteOptions options, IProgress<IdbProgress>? progress, CancellationToken cancellationToken)
    {
        var reporter = new ProgressReporter(progress, IdbStage.Write, GetTotal(input, options));
        foreach (long done in GetSteps(input, output, options))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (output.Pending >= FileOutput.ChunkSize)
                output.Flush();
            reporter.Report(done);
        }
        output.Flush();
        reporter.Finish();
    }

    private static async ValueTask RunAsync(IdbFile input, FileOutput output, IdbWriteOptions options, IProgress<IdbProgress>? progress, CancellationToken cancellationToken)
    {
        var reporter = new ProgressReporter(progress, IdbStage.Write, GetTotal(input, options));
        foreach (long done in GetSteps(input, output, options))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (output.Pending >= FileOutput.ChunkSize)
                await output.FlushAsync(cancellationToken).ConfigureAwait(false);
            reporter.Report(done);
        }
        await output.FlushAsync(cancellationToken).ConfigureAwait(false);
        reporter.Finish();
    }

    private static bool IsAllowed(HeaderVersion version, SectionCompression compression) => compression == SectionCompression.None
        || (version == HeaderVersion.V910 ? compression == SectionCompression.Zstd : compression == SectionCompression.Zlib);

    private static bool IsVerbatimCopy(IdbFile input, IdbWriteOptions options) => input.Header.Version == HeaderVersion.V910
        && !options.Reencode && (options.Compression ?? input.Header.StreamCompression) == input.Header.StreamCompression
        && !MustRebuildId0(input, options) && !HasEdits(input);

    private static bool IsSectionCopy(IdbFile input, in SectionInfo info, IdbWriteOptions options) =>
        !options.Reencode && (options.Compression ?? info.Compression) == info.Compression
        && !(info.Kind == SectionKind.Id0 && MustRebuildId0(input, options)) && !input.HasEdits(info.Kind);

    private static bool HasEdits(IdbFile input)
    {
        foreach (var kind in Enum.GetValues<SectionKind>())
        {
            if (input.HasEdits(kind))
                return true;
        }
        return false;
    }

    // Sections the steps read decoded; they are loaded before the steps start, so no step decompresses.
    private static SectionMask GetDecodedSections(IdbFile input, IdbWriteOptions options)
    {
        if (IsVerbatimCopy(input, options))
            return SectionMask.None;
        var mask = SectionMask.None;
        foreach (var info in input.Header.Sections)
        {
            if (info.IsPresent && (input.Header.Version == HeaderVersion.V910 || !IsSectionCopy(input, info, options)))
                mask |= SectionMasks.Of(info.Kind);
        }
        return mask;
    }

    // Write progress units: uncompressed section bytes, or file bytes for a verbatim copy.
    private static long GetTotal(IdbFile input, IdbWriteOptions options)
    {
        if (IsVerbatimCopy(input, options))
            return input.FileLength;
        long total = 0;
        foreach (var info in input.Header.Sections)
        {
            if (info.IsPresent)
                total += GetWeight(info);
        }
        return total;
    }

    private static long GetWeight(in SectionInfo info) => info.Length >= 0 ? info.Length : info.StoredLength;

    // Yields the write progress after each bounded piece of output.
    private static IEnumerable<long> GetSteps(IdbFile input, FileOutput output, IdbWriteOptions options)
    {
        if (IsVerbatimCopy(input, options))
        {
            foreach (double fraction in CopyFileBytes(input, 0, input.FileLength, output))
                yield return (long)(fraction * input.FileLength);
            yield break;
        }
        var steps = input.Header.Version == HeaderVersion.V910 ? WriteV910(input, output, options) : WriteV6(input, output, options);
        foreach (long done in steps)
            yield return done;
    }

    // Header placeholder, then each present section as u8 compression, u64 stored length and the
    // stored bytes; the CRC32 covers the stored bytes. Section and file headers are written last.
    private static IEnumerable<long> WriteV6(IdbFile input, FileOutput output, IdbWriteOptions options)
    {
        var header = input.Header;
        var sections = header.Sections.ToArray();
        BufferWriting.WriteZeros(output, header.Length);
        var sectionHeader = new byte[V6SectionHeaderLength];
        long done = 0;
        foreach (var kind in V6Order)
        {
            var info = header.GetSection(kind);
            if (!info.IsPresent)
                continue;
            long weight = GetWeight(info);
            var compression = options.Compression ?? info.Compression;
            long sectionHeaderOffset = output.Position;
            BufferWriting.WriteZeros(output, V6SectionHeaderLength);
            long dataOffset = output.Position;
            var crc = new Crc32();
            var stored = new CountingWriter(output, crc);
            long length;
            if (IsSectionCopy(input, info, options))
            {
                foreach (double fraction in CopyFileBytes(input, info.DataOffset, info.StoredLength, stored))
                    yield return done + (long)(fraction * weight);
                length = info.Length;
            }
            else if (compression == SectionCompression.Zlib)
            {
                using var compressor = new CompressingWriter(new ZLibStreamEncoder(new ZLibEncoder(options.ZlibLevel)), stored);
                foreach (double fraction in WriteSection(input, kind, options, compressor))
                    yield return done + (long)(fraction * weight);
                compressor.Finish();
                length = compressor.Written;
            }
            else
            {
                foreach (double fraction in WriteSection(input, kind, options, stored))
                    yield return done + (long)(fraction * weight);
                length = stored.Written;
            }
            sectionHeader[0] = (byte)compression;
            BinaryPrimitives.WriteUInt64LittleEndian(sectionHeader.AsSpan(1), (ulong)stored.Written);
            output.Overwrite(sectionHeaderOffset, sectionHeader);
            sections[(int)kind] = new SectionInfo(kind, dataOffset, stored.Written, compression, length, crc.GetCurrentHashAsUInt32());
            done += weight;
            yield return done;
        }
        WriteHeader(header.WithSections(sections, SectionCompression.None), output);
    }

    // Header placeholder, then the sections in slot order and a CRC32 of them as one stream,
    // zstd-compressed as one frame when asked (IDA 9.3 misreads streams of several frames).
    private static IEnumerable<long> WriteV910(IdbFile input, FileOutput output, IdbWriteOptions options)
    {
        var header = input.Header;
        var compression = options.Compression ?? header.StreamCompression;
        BufferWriting.WriteZeros(output, header.Length);
        var sections = new SectionInfo[IdbHeader.SectionCount];
        using var compressor = compression == SectionCompression.Zstd
            ? new CompressingWriter(new ZstdStreamEncoder(new ZstandardEncoder(options.ZstdLevel)), output)
            : null;
        IBufferWriter<byte> stream = compressor is null ? output : compressor;
        var crc = new Crc32();
        var data = new CountingWriter(stream, crc);
        long done = 0;
        for (int i = 0; i < IdbHeader.SectionCount; i++)
        {
            var info = header.GetSection((SectionKind)i);
            long offset = data.Written;
            if (info.IsPresent)
            {
                long weight = GetWeight(info);
                foreach (double fraction in WriteSection(input, info.Kind, options, data))
                    yield return done + (long)(fraction * weight);
                done += weight;
                yield return done;
            }
            long length = data.Written - offset;
            sections[i] = new SectionInfo(info.Kind, offset, length, compression, length, 0);
        }
        BinaryPrimitives.WriteUInt32LittleEndian(stream.GetSpan(4), crc.GetCurrentHashAsUInt32());
        stream.Advance(4);
        compressor?.Finish();
        WriteHeader(header.WithSections(sections, compression), output);
    }

    private static void WriteHeader(IdbHeader header, FileOutput output)
    {
        var bytes = new byte[HeaderWriter.GetLength(header)];
        HeaderWriter.Write(header, bytes);
        output.Overwrite(0, bytes);
    }

    private static bool MustRebuildId0(IdbFile input, IdbWriteOptions options) =>
        input.Header.GetSection(SectionKind.Id0).IsPresent && (options.RebuildId0 || input.Id0.Overlay is { Count: > 0 });

    // Uncompressed section bytes, copied from the input or encoded from the decoded tables. Yields the
    // share of the section done.
    private static IEnumerable<double> WriteSection(IdbFile input, SectionKind kind, IdbWriteOptions options, IBufferWriter<byte> output)
    {
        var section = input.GetSection(kind)!;
        if (kind == SectionKind.Id0 && MustRebuildId0(input, options))
            return Id0Writer.GetRebuildSteps(input.Id0, output);
        if (!options.Reencode && !input.HasEdits(kind))
            return CopySection(input, section, output);
        return kind switch
        {
            SectionKind.Id0 => Id0Writer.GetSectionSteps(input.Id0, output),
            SectionKind.Id1 => WriteId1(input, output),
            SectionKind.Nam => WriteNam(input, output),
            SectionKind.Til when section.Length > 0 => TilWriter.GetSectionSteps(input.LocalTypes!, output),
            SectionKind.Id2 when input.Flags.Id2Layout is not null && input.Flags.HasId2Edits => WriteId2Edits(input, output),
            SectionKind.Id2 when input.Flags.Id2Layout is not null => WriteId2(input, output),
            _ => CopySection(input, section, output),
        };
    }

    private static IEnumerable<double> WriteId1(IdbFile input, IBufferWriter<byte> output)
    {
        var flags = input.Flags;
        var writer = new Id1Writer(output, input.Header.WordSize, flags.Id1Header, flags.Ranges);
        var ranges = flags.Ranges.ToArray();
        Array.Sort(ranges, static (a, b) => a.Offset.CompareTo(b.Offset));
        long total = 0, done = 0;
        foreach (var range in ranges)
            total += flags.GetFlags(range).Length;
        foreach (var range in ranges)
        {
            int length = flags.GetFlags(range).Length;
            for (int at = 0; at < length; at += FlagChunk)
            {
                int n = Math.Min(FlagChunk, length - at);
                writer.WriteFlags(flags.GetFlags(range).Slice(at, n));
                done += n;
                yield return (double)done / total;
            }
        }
        writer.Finish(flags.Id1Header.IsVaStar ? default : flags.Id1Tail);
    }

    private static IEnumerable<double> WriteNam(IdbFile input, IBufferWriter<byte> output)
    {
        var names = input.Names;
        long total = names.Count;
        var writer = new NamWriter(output, input.Header.WordSize, names.Header, total);
        var batch = new ulong[512];
        long done = 0;
        ulong next = 0;
        // A ref struct enumerator cannot live across yields, so each step starts after the last address.
        while (done < total)
        {
            long end = Math.Min(done + NameChunk, total);
            int n = 0;
            foreach (ulong address in names.EnumerateAddresses(next))
            {
                batch[n++] = address;
                if (n == batch.Length)
                {
                    writer.WriteAddresses(batch);
                    n = 0;
                }
                next = address + 1;
                if (++done == end)
                    break;
            }
            writer.WriteAddresses(batch.AsSpan(0, n));
            if (done < end)
                throw new InvalidOperationException("NAM list ended early");
            yield return (double)done / total;
        }
        writer.Finish();
    }

    private static IEnumerable<double> WriteId2(IdbFile input, IBufferWriter<byte> output)
    {
        var flags = input.Flags;
        var raw = flags.SparseRawEntries();
        var kept = flags.Id2Layout!;
        var writer = new Id2Writer(output, input.Header.WordSize, kept.FirstRanges, kept.SecondRanges);
        int total = raw.Length;
        for (int start = 0; start < total; start += SparseChunk)
        {
            int end = Math.Min(start + SparseChunk, total);
            for (int i = start; i < end; i++)
                writer.Add(raw[i].Entry);
            yield return (double)end / total;
        }
        writer.Finish();
    }

    /// <summary>
    /// Rebuilds ID2 from an edited section: the entries the database kept, unchanged, then the
    /// entries the edits added. Entries the edits replaced are written from the database.
    /// </summary>
    private static IEnumerable<double> WriteId2Edits(IdbFile input, IBufferWriter<byte> output)
    {
        var flags = input.Flags;
        var layout = flags.Id2Layout!;
        var writer = new Id2Writer(output, input.Header.WordSize, layout.FirstRanges, layout.SecondRanges);
        int total = flags.SparseEntries.Length;
        for (int start = 0; start < total; start += SparseChunk)
        {
            int end = Math.Min(start + SparseChunk, total);
            for (int i = start; i < end; i++)
                writer.Add(flags.SparseEntries[i]);
            yield return (double)end / total;
        }
        foreach (var entry in flags.AddedSparseEntries)
            writer.Add(entry);
        writer.Finish();
    }

    private static IEnumerable<double> CopySection(IdbFile input, Section section, IBufferWriter<byte> output)
    {
        for (long done = 0; done < section.Length;)
        {
            int n = (int)Math.Min(CopyChunk, section.Length - done);
            BufferWriting.WriteBytes(output, section.GetSpan(done, n));
            if (IsReleasePoint(input, done, done + n))
                section.ReleaseMappedPages();
            done += n;
            yield return (double)done / section.Length;
        }
    }

    private static IEnumerable<double> CopyFileBytes(IdbFile input, long offset, long length, IBufferWriter<byte> output)
    {
        for (long done = 0; done < length;)
        {
            int n = (int)Math.Min(CopyChunk, length - done);
            BufferWriting.WriteBytes(output, input.GetFileBytes(offset + done, n));
            if (IsReleasePoint(input, done, done + n))
                input.ReleaseMappedPages();
            done += n;
            yield return (double)done / length;
        }
    }

    // True when copying from `before` to `after` crosses a multiple of the open option PageReleaseInterval.
    private static bool IsReleasePoint(IdbFile input, long before, long after)
    {
        long interval = input.PageReleaseInterval;
        return interval > 0 && before / interval != after / interval;
    }
}
