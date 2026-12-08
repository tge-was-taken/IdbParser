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
/// read; the output goes to a temporary file in the output folder that replaces the output path
/// when complete.
/// </summary>
public static class IdbWriter
{
    /// <summary>Uncompressed bytes per zstd frame in a v910 stream.</summary>
    public const long ZstdFrameSize = 32L << 20;

    private const int CopyChunk = 1 << 20;
    private const int V6SectionHeaderLength = 9;

    private static readonly SectionKind[] V6Order = [SectionKind.Id0, SectionKind.Id1, SectionKind.Nam, SectionKind.Seg, SectionKind.Til, SectionKind.Id2];

    private static readonly string[] UnpackedExtensions = [".id0", ".id1", ".id2", ".nam", ".til"];

    public static void Write(IdbFile input, string outputPath, IdbWriteOptions? options = null)
    {
        options ??= new IdbWriteOptions();
        var header = input.Header;
        if (header.Version is not (HeaderVersion.V6 or HeaderVersion.V910))
            throw new NotSupportedException($"writing header version {(ushort)header.Version} is not supported; only v6 and v910");
        var compression = options.Compression;
        if (compression is SectionCompression c && !IsAllowed(header.Version, c))
            throw new NotSupportedException($"{c} compression is not available for header version {(ushort)header.Version}");
        if (FileIdentity.IsSameFile(input.Path, outputPath))
            throw new IOException($"output {outputPath} is the input file");
        foreach (string extension in UnpackedExtensions)
        {
            string unpacked = Path.ChangeExtension(input.Path, extension);
            if (File.Exists(unpacked))
                throw new IOException($"{unpacked} exists: the database is open in IDA or was not closed cleanly");
        }

        string fullPath = Path.GetFullPath(outputPath);
        string temp = Path.Combine(Path.GetDirectoryName(fullPath)!, $"{Path.GetFileName(fullPath)}.tmp-{Guid.NewGuid():N}");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1))
            using (var output = new FileOutput(stream.SafeFileHandle))
            {
                if (header.Version == HeaderVersion.V910)
                    WriteV910(input, output, options);
                else
                    WriteV6(input, output, options);
                output.Flush();
                stream.Flush(flushToDisk: true);
            }
            File.Move(temp, fullPath, overwrite: true);
        }
        catch
        {
            if (File.Exists(temp))
                File.Delete(temp);
            throw;
        }
    }

    private static bool IsAllowed(HeaderVersion version, SectionCompression compression) => compression == SectionCompression.None
        || (version == HeaderVersion.V910 ? compression == SectionCompression.Zstd : compression == SectionCompression.Zlib);

    // Header placeholder, then each present section as u8 compression, u64 stored length and the
    // stored bytes; the CRC32 covers the stored bytes. Section and file headers are written last.
    private static void WriteV6(IdbFile input, FileOutput output, IdbWriteOptions options)
    {
        var header = input.Header;
        var sections = header.Sections.ToArray();
        BufferWriting.WriteZeros(output, header.Length);
        Span<byte> sectionHeader = stackalloc byte[V6SectionHeaderLength];
        foreach (var kind in V6Order)
        {
            var info = header.GetSection(kind);
            if (!info.IsPresent)
                continue;
            var compression = options.Compression ?? info.Compression;
            long sectionHeaderOffset = output.Position;
            BufferWriting.WriteZeros(output, V6SectionHeaderLength);
            long dataOffset = output.Position;
            var crc = new Crc32();
            var stored = new CountingWriter(output, crc);
            long length;
            bool rebuild = kind == SectionKind.Id0 && MustRebuildId0(input, options);
            if (!options.Reencode && !rebuild && compression == info.Compression)
            {
                CopyFileBytes(input, info.DataOffset, info.StoredLength, stored);
                length = info.Length;
            }
            else if (compression == SectionCompression.Zlib)
            {
                using var compressor = new CompressingWriter(new ZLibStreamEncoder(new ZLibEncoder(options.ZlibLevel)), stored);
                WriteSection(input, kind, options, compressor);
                compressor.Finish();
                length = compressor.Written;
            }
            else
            {
                WriteSection(input, kind, options, stored);
                length = stored.Written;
            }
            sectionHeader[0] = (byte)compression;
            BinaryPrimitives.WriteUInt64LittleEndian(sectionHeader[1..], (ulong)stored.Written);
            output.Overwrite(sectionHeaderOffset, sectionHeader);
            sections[(int)kind] = new SectionInfo(kind, dataOffset, stored.Written, compression, length, crc.GetCurrentHashAsUInt32());
        }
        WriteHeader(header.WithSections(sections, SectionCompression.None), output);
    }

    // Header placeholder, then the sections in slot order and a CRC32 of them as one stream,
    // zstd-compressed with a new frame every 32 MiB of input when asked.
    private static void WriteV910(IdbFile input, FileOutput output, IdbWriteOptions options)
    {
        var header = input.Header;
        var compression = options.Compression ?? header.StreamCompression;
        if (!options.Reencode && compression == header.StreamCompression && !MustRebuildId0(input, options))
        {
            CopyFileBytes(input, 0, input.FileLength, output);
            return;
        }
        BufferWriting.WriteZeros(output, header.Length);
        var sections = new SectionInfo[IdbHeader.SectionCount];
        using var compressor = compression == SectionCompression.Zstd
            ? new CompressingWriter(new ZstdStreamEncoder(new ZstandardEncoder(options.ZstdLevel)), output, ZstdFrameSize)
            : null;
        IBufferWriter<byte> stream = compressor is null ? output : compressor;
        var crc = new Crc32();
        var data = new CountingWriter(stream, crc);
        foreach (var info in header.Sections)
        {
            long offset = data.Written;
            if (info.IsPresent)
                WriteSection(input, info.Kind, options, data);
            long length = data.Written - offset;
            sections[(int)info.Kind] = new SectionInfo(info.Kind, offset, length, compression, length, 0);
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

    // Uncompressed section bytes: copied from the input, or encoded from the decoded tables.
    private static void WriteSection(IdbFile input, SectionKind kind, IdbWriteOptions options, IBufferWriter<byte> output)
    {
        var section = input.GetSection(kind)!;
        if (kind == SectionKind.Id0 && MustRebuildId0(input, options))
        {
            Id0Writer.WriteRebuiltSection(input.Id0, output);
            return;
        }
        if (!options.Reencode)
        {
            CopySection(section, output);
            return;
        }
        switch (kind)
        {
            case SectionKind.Id0:
                Id0Writer.WriteSection(input.Id0, output);
                break;
            case SectionKind.Id1:
                WriteId1(input, output);
                break;
            case SectionKind.Nam:
                WriteNam(input, output);
                break;
            case SectionKind.Til when section.Length > 0:
                TilWriter.WriteSection(input.LocalTypes!, output);
                break;
            case SectionKind.Id2 when input.Flags.Id2Layout is Id2Layout layout:
                var writer = new Id2Writer(output, input.Header.WordSize, layout.FirstRanges, layout.SecondRanges);
                foreach (var entry in input.Flags.SparseEntries)
                    writer.Add(entry);
                writer.Finish();
                break;
            default:
                CopySection(section, output);
                break;
        }
    }

    private static void WriteId1(IdbFile input, IBufferWriter<byte> output)
    {
        var flags = input.Flags;
        var writer = new Id1Writer(output, input.Header.WordSize, flags.Id1Header, flags.Ranges);
        var ranges = flags.Ranges.ToArray();
        Array.Sort(ranges, static (a, b) => a.Offset.CompareTo(b.Offset));
        foreach (var range in ranges)
            writer.WriteFlags(flags.GetFlags(range));
        writer.Finish(flags.Id1Header.IsVaStar ? default : flags.Id1Tail);
    }

    private static void WriteNam(IdbFile input, IBufferWriter<byte> output)
    {
        var names = input.Names;
        var writer = new NamWriter(output, input.Header.WordSize, names.Header, names.Count);
        Span<ulong> batch = stackalloc ulong[512];
        int n = 0;
        foreach (ulong address in names.EnumerateAddresses())
        {
            batch[n++] = address;
            if (n == batch.Length)
            {
                writer.WriteAddresses(batch);
                n = 0;
            }
        }
        writer.WriteAddresses(batch[..n]);
        writer.Finish();
    }

    private static void CopySection(Section section, IBufferWriter<byte> output)
    {
        for (long done = 0; done < section.Length; done += CopyChunk)
            BufferWriting.WriteBytes(output, section.GetSpan(done, (int)Math.Min(CopyChunk, section.Length - done)));
    }

    private static void CopyFileBytes(IdbFile input, long offset, long length, IBufferWriter<byte> output)
    {
        for (long done = 0; done < length; done += CopyChunk)
            BufferWriting.WriteBytes(output, input.GetFileBytes(offset + done, (int)Math.Min(CopyChunk, length - done)));
    }
}
