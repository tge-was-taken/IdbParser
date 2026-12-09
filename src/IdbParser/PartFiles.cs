using System.Buffers.Binary;
using System.IO.Hashing;

namespace IdbParser;

public sealed record IdbPackOptions
{
    /// <summary>Header version of the packed file: V910 (IDA 9) or V6.</summary>
    public HeaderVersion Version { get; init; } = HeaderVersion.V910;

    /// <summary>None or Zstd for v910, None or Zlib for v6.</summary>
    public SectionCompression Compression { get; init; } = SectionCompression.None;

    /// <summary>Word size marker; null takes it from the output extension (.idb: IDA1, else IDA2).</summary>
    public IdbMagic? Magic { get; init; }

    public int ZlibLevel { get; init; } = 6;

    public int ZstdLevel { get; init; } = 3;
}

/// <summary>
/// IDA's unpacked database: one file per section, named after the database (spec: Part files). A part
/// file holds the decoded section bytes and nothing else.
/// </summary>
internal static class PartFiles
{
    private const int CopyChunk = 1 << 20;

    // IDA packs part files with this value at header offset 0x16 (spec: Part files).
    private const uint PackedUnknown16 = 2;

    private const long V910HeaderSize = 0x6D;

    private static readonly string[] Extensions = [".id0", ".id1", ".nam", ".seg", ".til", ".id2"];

    private static readonly SectionKind[] V6Order = [SectionKind.Id0, SectionKind.Id1, SectionKind.Nam, SectionKind.Seg, SectionKind.Til, SectionKind.Id2];

    public static string GetExtension(SectionKind kind) => Extensions[(int)kind];

    public static async ValueTask<string[]> UnpackAsync(IdbFile input, string folder, bool useAsync, IProgress<IdbProgress>? progress, CancellationToken cancellationToken)
    {
        foreach (var kind in Enum.GetValues<SectionKind>())
        {
            if (input.HasEdits(kind))
                throw new InvalidOperationException($"{kind} has unsaved edits; write the database before unpacking it");
        }
        if (useAsync)
            await input.LoadSectionsAsync(null, cancellationToken).ConfigureAwait(false);
        else
            input.LoadSections(null, cancellationToken);

        Directory.CreateDirectory(folder);
        string name = Path.GetFileNameWithoutExtension(input.Path);
        var paths = new List<string>();
        long total = 0;
        foreach (var info in input.Header.Sections)
        {
            if (info.IsPresent)
                total += input.GetSection(info.Kind)!.Length;
        }
        var reporter = new ProgressReporter(progress, IdbStage.Write, total);
        long done = 0;
        var buffer = new byte[CopyChunk];
        try
        {
            foreach (var kind in Enum.GetValues<SectionKind>())
            {
                var section = input.GetSection(kind);
                if (section is null)
                    continue;
                string path = Path.Combine(folder, name + GetExtension(kind));
                using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 0, useAsync);
                paths.Add(path);
                for (long offset = 0; offset < section.Length; offset += CopyChunk)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    int length = (int)Math.Min(CopyChunk, section.Length - offset);
                    section.GetSpan(offset, length).CopyTo(buffer);
                    if (useAsync)
                        await file.WriteAsync(buffer.AsMemory(0, length), cancellationToken).ConfigureAwait(false);
                    else
                        file.Write(buffer, 0, length);
                    done += length;
                    reporter.Report(done);
                }
            }
        }
        catch
        {
            foreach (string path in paths)
                File.Delete(path);
            throw;
        }
        return [.. paths];
    }

    public static async ValueTask PackAsync(string folder, string outputPath, IdbPackOptions options, bool useAsync, IProgress<IdbProgress>? progress, CancellationToken cancellationToken)
    {
        if (options.Version is not (HeaderVersion.V6 or HeaderVersion.V910))
            throw new NotSupportedException($"packing header version {(ushort)options.Version} is not supported; only v6 and v910");
        bool allowed = options.Compression == SectionCompression.None
            || options.Compression == (options.Version == HeaderVersion.V910 ? SectionCompression.Zstd : SectionCompression.Zlib);
        if (!allowed)
            throw new NotSupportedException($"{options.Compression} compression is not available for header version {(ushort)options.Version}");

        string fullPath = Path.GetFullPath(outputPath);
        string?[] parts = FindParts(folder, Path.GetFileNameWithoutExtension(fullPath));
        var magic = options.Magic ?? (Path.GetExtension(fullPath).Equals(".idb", StringComparison.OrdinalIgnoreCase) ? IdbMagic.Ida1 : IdbMagic.Ida2);
        string temp = Path.Combine(Path.GetDirectoryName(fullPath)!, $"{Path.GetFileName(fullPath)}.tmp-{Guid.NewGuid():N}");
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 0, useAsync))
            {
                // A compressed pack reports progress from the second write only, so stages stay in order.
                var copyProgress = new CopyProgress(options.Compression == SectionCompression.None ? progress : null, GetTotal(parts));
                if (options.Version == HeaderVersion.V910)
                    await WriteV910Async(parts, magic, output, useAsync, copyProgress, cancellationToken).ConfigureAwait(false);
                else
                    await WriteV6Async(parts, magic, output, useAsync, copyProgress, cancellationToken).ConfigureAwait(false);
                output.Flush(flushToDisk: true);
            }
            if (options.Compression == SectionCompression.None)
            {
                FileReplace.Move(temp, fullPath);
                return;
            }
            using var packed = IdbFile.Open(temp);
            var writeOptions = new IdbWriteOptions { Compression = options.Compression, ZlibLevel = options.ZlibLevel, ZstdLevel = options.ZstdLevel };
            if (useAsync)
                await IdbWriter.WriteAsync(packed, fullPath, writeOptions, progress, cancellationToken).ConfigureAwait(false);
            else
                IdbWriter.Write(packed, fullPath, writeOptions, progress, cancellationToken);
        }
        finally
        {
            File.Delete(temp);
        }
    }

    /// <summary>Part file paths by section kind, null where absent. Names come from <paramref name="name"/>, else the only set in the folder.</summary>
    internal static string?[] FindParts(string folder, string name)
    {
        if (!File.Exists(Path.Combine(folder, name + ".id0")))
        {
            var names = Directory.EnumerateFiles(folder, "*.id0").Select(Path.GetFileNameWithoutExtension).ToArray();
            if (names.Length != 1)
                throw new FileNotFoundException(names.Length == 0
                    ? $"{folder} has no .id0 part file"
                    : $"{folder} has several databases ({string.Join(", ", names)}); name the output after one of them");
            name = names[0]!;
        }
        var parts = new string?[IdbHeader.SectionCount];
        for (int i = 0; i < parts.Length; i++)
        {
            string path = Path.Combine(folder, name + Extensions[i]);
            parts[i] = File.Exists(path) && new FileInfo(path).Length > 0 ? path : null;
        }
        return parts;
    }

    // Header, the parts back to back in slot order, then a CRC32 of the stream (spec: Header v910).
    private static async ValueTask WriteV910Async(string?[] parts, IdbMagic magic, FileStream output, bool useAsync, CopyProgress progress, CancellationToken cancellationToken)
    {
        var sections = new SectionInfo[IdbHeader.SectionCount];
        long offset = 0;
        for (int i = 0; i < sections.Length; i++)
        {
            long length = parts[i] is string path ? new FileInfo(path).Length : 0;
            sections[i] = new SectionInfo((SectionKind)i, offset, length, SectionCompression.None, length, 0);
            offset += length;
        }
        var header = new IdbHeader(magic, HeaderVersion.V910, sections, new byte[HeaderReader.V910Length])
        {
            HeaderSize = V910HeaderSize,
            StreamOffset = HeaderReader.V910Length,
            Unknown16 = PackedUnknown16,
            OpaqueStorage = new byte[IdbHeader.OpaqueLength],
        };
        await WriteAsync(output, EncodeHeader(header), useAsync, cancellationToken).ConfigureAwait(false);

        var crc = new Crc32();
        foreach (string? path in parts)
        {
            if (path is not null)
                await CopyAsync(path, output, crc, useAsync, progress, cancellationToken).ConfigureAwait(false);
        }
        var trailer = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(trailer, crc.GetCurrentHashAsUInt32());
        await WriteAsync(output, trailer, useAsync, cancellationToken).ConfigureAwait(false);
    }

    // Header, then per present section a u8 compression and u64 length before its bytes (spec: Header v5, v6).
    private static async ValueTask WriteV6Async(string?[] parts, IdbMagic magic, FileStream output, bool useAsync, CopyProgress progress, CancellationToken cancellationToken)
    {
        var sections = new SectionInfo[IdbHeader.SectionCount];
        for (int i = 0; i < sections.Length; i++)
            sections[i] = new SectionInfo((SectionKind)i, 0, 0, SectionCompression.None, 0, 0);
        int headerLength = HeaderReader.V6Length;
        output.Position = headerLength;
        var sectionHeader = new byte[9];
        foreach (var kind in V6Order)
        {
            string? path = parts[(int)kind];
            if (path is null)
                continue;
            long length = new FileInfo(path).Length;
            sectionHeader[0] = (byte)SectionCompression.None;
            BinaryPrimitives.WriteUInt64LittleEndian(sectionHeader.AsSpan(1), (ulong)length);
            await WriteAsync(output, sectionHeader, useAsync, cancellationToken).ConfigureAwait(false);
            long dataOffset = output.Position;
            var crc = new Crc32();
            await CopyAsync(path, output, crc, useAsync, progress, cancellationToken).ConfigureAwait(false);
            sections[(int)kind] = new SectionInfo(kind, dataOffset, length, SectionCompression.None, length, crc.GetCurrentHashAsUInt32());
        }
        var header = new IdbHeader(magic, HeaderVersion.V6, sections, new byte[headerLength])
        {
            DescriptionOffset = HeaderReader.V6Description,
            Unknown16 = PackedUnknown16,
            OpaqueStorage = new byte[IdbHeader.OpaqueLength],
        };
        output.Position = 0;
        await WriteAsync(output, EncodeHeader(header), useAsync, cancellationToken).ConfigureAwait(false);
        output.Position = output.Length;
    }

    private static byte[] EncodeHeader(IdbHeader header)
    {
        var bytes = new byte[HeaderWriter.GetLength(header)];
        HeaderWriter.Write(header, bytes);
        return bytes;
    }

    private static long GetTotal(string?[] parts) => parts.Sum(path => path is null ? 0 : new FileInfo(path).Length);

    private static async ValueTask CopyAsync(string path, FileStream output, Crc32 crc, bool useAsync, CopyProgress progress, CancellationToken cancellationToken)
    {
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 0, useAsync);
        var buffer = new byte[CopyChunk];
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int read = useAsync
                ? await input.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)
                : input.Read(buffer, 0, buffer.Length);
            if (read == 0)
                return;
            crc.Append(buffer.AsSpan(0, read));
            await WriteAsync(output, buffer.AsMemory(0, read), useAsync, cancellationToken).ConfigureAwait(false);
            progress.Add(read);
        }
    }

    private static async ValueTask WriteAsync(FileStream output, ReadOnlyMemory<byte> bytes, bool useAsync, CancellationToken cancellationToken)
    {
        if (useAsync)
            await output.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        else
            output.Write(bytes.Span);
    }

    // A class so the copy steps of one pack share one reporter across awaits.
    private sealed class CopyProgress(IProgress<IdbProgress>? progress, long total)
    {
        private ProgressReporter reporter = new(progress, IdbStage.Write, total);
        private long done;

        public void Add(long count)
        {
            done += count;
            reporter.Report(done);
        }
    }
}
