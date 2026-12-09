using System.Buffers.Binary;
using System.IO.Compression;
using System.IO.Hashing;

namespace IdbParser.Salvage;

/// <summary>Decoded section bytes found in a damaged file, and the container format to write them back in.</summary>
internal sealed class SalvagedContainer
{
    public IdbMagic Magic { get; init; } = IdbMagic.Ida2;
    public HeaderVersion Version { get; init; } = HeaderVersion.V910;
    public SectionCompression Compression { get; init; }
    public byte[]?[] Sections { get; } = new byte[]?[IdbHeader.SectionCount];
}

/// <summary>
/// Reads the file header and sections without trusting them (spec: Container): bad fields are
/// reported and replaced by what the section bytes themselves show (magics, page counts).
/// </summary>
internal static class ContainerSalvage
{
    private const int V910HeaderEnd = 0xED;
    private const int V6HeaderEnd = 0x7C;
    private const int CrcLength = 4;

    private static readonly SectionKind[] FileOrder = [SectionKind.Id0, SectionKind.Id1, SectionKind.Nam, SectionKind.Seg, SectionKind.Til, SectionKind.Id2];

    public static SalvagedContainer Read(ReadOnlySpan<byte> file, string path, SalvageReport report)
    {
        var magic = ReadMagic(file, path, report);
        if (file.Length < 0x20)
        {
            report.Add(SalvageFaultKind.Truncated, null, file.Length, $"file of {file.Length} bytes has no complete header");
            return new SalvagedContainer { Magic = magic };
        }
        if (BinaryPrimitives.ReadUInt32LittleEndian(file[0x1A..]) != 0xAABBCCDD)
            report.Add(SalvageFaultKind.BadHeaderField, null, 0x1A, "bad header signature");
        ushort version = BinaryPrimitives.ReadUInt16LittleEndian(file[0x1E..]);
        bool v910 = version == (ushort)HeaderVersion.V910;
        if (version is not ((ushort)HeaderVersion.V910 or (ushort)HeaderVersion.V6 or (ushort)HeaderVersion.V5))
        {
            v910 = file.Length >= 0x0E && BinaryPrimitives.ReadUInt64LittleEndian(file[0x06..]) == 0x6D;
            report.Add(SalvageFaultKind.BadHeaderField, null, 0x1E, $"header version {version}; read as {(v910 ? "910" : "6")}");
        }
        return v910 ? ReadV910(file, magic, report) : ReadV6(file, magic, report);
    }

    private static IdbMagic ReadMagic(ReadOnlySpan<byte> file, string path, SalvageReport report)
    {
        if (file.Length >= 4 && file[..4].SequenceEqual("IDA1"u8))
            return IdbMagic.Ida1;
        if (file.Length >= 4 && file[..4].SequenceEqual("IDA2"u8))
            return IdbMagic.Ida2;
        var guess = Path.GetExtension(path).Equals(".idb", StringComparison.OrdinalIgnoreCase) ? IdbMagic.Ida1 : IdbMagic.Ida2;
        report.Add(SalvageFaultKind.BadMagic, null, 0, $"no IDA1 or IDA2 magic; {guess} from the file name");
        return guess;
    }

    private static SalvagedContainer ReadV910(ReadOnlySpan<byte> file, IdbMagic magic, SalvageReport report)
    {
        if (file.Length < V910HeaderEnd)
        {
            report.Add(SalvageFaultKind.Truncated, null, file.Length, $"file ends inside the 0x{V910HeaderEnd:X}-byte v910 header");
            return new SalvagedContainer { Magic = magic, Version = HeaderVersion.V910 };
        }
        uint snapshots = BinaryPrimitives.ReadUInt32LittleEndian(file[0x59..]);
        long expected = snapshots < 0x10000 ? V910HeaderEnd + 8L * snapshots : V910HeaderEnd;
        long streamOffset = (long)BinaryPrimitives.ReadUInt64LittleEndian(file[0x0E..]);
        if (streamOffset != expected)
        {
            report.Add(SalvageFaultKind.BadHeaderField, null, 0x0E, $"data stream offset 0x{streamOffset:X}; using 0x{expected:X}");
            streamOffset = Math.Min(expected, file.Length);
        }
        if (snapshots > 0)
            report.Add(SalvageFaultKind.NotKept, null, 0x59, $"{snapshots} snapshot records and the description are not written to a rebuilt database");

        var compression = (SectionCompression)file[0x20];
        var stream = file[(int)streamOffset..];
        if (compression is not (SectionCompression.None or SectionCompression.Zstd))
        {
            compression = stream.StartsWith((ReadOnlySpan<byte>)[0x28, 0xB5, 0x2F, 0xFD]) ? SectionCompression.Zstd : SectionCompression.None;
            report.Add(SalvageFaultKind.BadHeaderField, null, 0x20, $"stream compression {file[0x20]}; read as {compression}");
        }
        var sizes = new long[IdbHeader.SectionCount];
        long total = 0;
        for (int i = 0; i < sizes.Length; i++)
        {
            ulong size = BinaryPrimitives.ReadUInt64LittleEndian(file[(0x21 + 8 * i)..]);
            sizes[i] = size > int.MaxValue ? -1 : (long)size;
            if (sizes[i] < 0)
                report.Add(SalvageFaultKind.BadSectionBounds, (SectionKind)i, 0x21 + 8 * i, $"size 0x{size:X} too large; located by its magic");
            else
                total += sizes[i];
        }

        byte[] decoded = compression == SectionCompression.Zstd ? DecodeZstd(stream, total + CrcLength, report) : stream.ToArray();
        var result = new SalvagedContainer { Magic = magic, Version = HeaderVersion.V910, Compression = compression };
        long end = Split(decoded, sizes, result, report);
        CheckStreamCrc(decoded, end, report);
        return result;
    }

    private static byte[] DecodeZstd(ReadOnlySpan<byte> source, long expected, SalvageReport report)
    {
        using var decoder = new ZstandardDecoder();
        var output = new MemoryStream();
        var buffer = new byte[1 << 16];
        int consumed = 0;
        while (true)
        {
            var status = decoder.Decompress(source[consumed..], buffer, out int read, out int written);
            consumed += read;
            output.Write(buffer, 0, written);
            if (status == System.Buffers.OperationStatus.Done)
                break;
            if (status == System.Buffers.OperationStatus.DestinationTooSmall)
                continue;
            string why = status == System.Buffers.OperationStatus.InvalidData ? "invalid data" : "stream ends early";
            report.Add(SalvageFaultKind.DecompressionFailed, null, consumed, $"zstd stream: {why} after {output.Length} decoded bytes");
            break;
        }
        if (output.Length != expected)
            report.Add(SalvageFaultKind.DecompressionFailed, null, 0, $"zstd stream decodes to {output.Length} bytes, header sizes and checksum make {expected}");
        return output.ToArray();
    }

    private static byte[] DecodeZlib(ReadOnlySpan<byte> source, SectionKind kind, long fileOffset, SalvageReport report)
    {
        var output = new MemoryStream();
        using var input = new MemoryStream(source.ToArray());
        try
        {
            using var zlib = new ZLibStream(input, CompressionMode.Decompress);
            zlib.CopyTo(output);
        }
        catch (InvalidDataException e)
        {
            report.Add(SalvageFaultKind.DecompressionFailed, kind, fileOffset, $"zlib stream: {e.Message} after {output.Length} decoded bytes");
        }
        return output.ToArray();
    }

    // Slots in stream order; a slot whose stated size does not end at the next section's magic is cut
    // where the magic is. Returns the end of the last section, where the CRC32 follows.
    private static long Split(byte[] stream, long[] sizes, SalvagedContainer result, SalvageReport report)
    {
        long at = 0;
        int last = Array.FindLastIndex(sizes, s => s != 0);
        for (int i = 0; i < sizes.Length; i++)
        {
            var kind = (SectionKind)i;
            if (sizes[i] == 0)
                continue;
            long start = at;
            if (start >= stream.Length)
            {
                report.Add(SalvageFaultKind.SectionMissing, kind, start, "data ends before the section");
                continue;
            }
            if (!HasMagic(stream, start, kind) && IsChainConsistent(stream, start, sizes, i))
            {
                report.Add(SalvageFaultKind.BadMagic, kind, start, "no section magic; stated bounds used");
            }
            else if (!HasMagic(stream, start, kind))
            {
                long found = FindMagic(stream, start, kind);
                report.Add(SalvageFaultKind.BadMagic, kind, start, found < 0 ? "no section magic; stated bounds used" : $"section magic found at stream offset 0x{found:X}, not 0x{start:X}");
                if (found >= 0)
                    start = found;
            }
            long end = sizes[i] < 0 ? -1 : start + sizes[i];
            long next = FindNextSection(stream, start, sizes, i);
            if (next >= 0 && next != end)
            {
                report.Add(SalvageFaultKind.BadSectionBounds, kind, start, $"stated size 0x{sizes[i]:X}, next section starts after 0x{next - start:X} bytes");
                end = next;
            }
            long limit = i == last ? Math.Max(stream.Length - CrcLength, start) : stream.Length;
            if (end < 0)
                end = limit;
            if (end > limit)
            {
                report.Add(end > stream.Length ? SalvageFaultKind.Truncated : SalvageFaultKind.BadSectionBounds, kind, Math.Min(end, stream.Length),
                    $"0x{end - limit:X} of 0x{end - start:X} bytes past the end of the data");
                end = limit;
            }
            result.Sections[i] = stream[(int)start..(int)end];
            at = end;
        }
        return at;
    }

    // Start of the first later present section, found by its magic at its expected place or after.
    private static long FindNextSection(byte[] stream, long start, long[] sizes, int slot)
    {
        long expected = sizes[slot] < 0 ? -1 : start + sizes[slot];
        for (int j = slot + 1; j < sizes.Length; j++)
        {
            if (sizes[j] == 0)
                continue;
            var kind = (SectionKind)j;
            if (expected >= 0 && (HasMagic(stream, expected, kind) || IsChainConsistent(stream, expected, sizes, j)))
                return expected;
            return FindMagic(stream, start + 1, kind);
        }
        return -1;
    }

    // A later section's magic sits where the stated sizes put it, so only the magic at `at` is damaged.
    private static bool IsChainConsistent(byte[] stream, long at, long[] sizes, int slot)
    {
        if (at > stream.Length)
            return false;
        for (int j = slot; j < sizes.Length; j++)
        {
            if (sizes[j] < 0)
                return false;
            if (sizes[j] == 0)
                continue;
            if (j > slot && HasMagic(stream, at, (SectionKind)j))
                return true;
            at += sizes[j];
        }
        return at + CrcLength == stream.Length;
    }

    private static void CheckStreamCrc(byte[] stream, long end, SalvageReport report)
    {
        if (stream.Length < end + CrcLength)
        {
            report.Add(SalvageFaultKind.Truncated, null, stream.Length, "data stream ends before its CRC32");
            return;
        }
        uint stored = BinaryPrimitives.ReadUInt32LittleEndian(stream.AsSpan((int)end));
        uint computed = Crc32.HashToUInt32(stream.AsSpan(0, (int)end));
        if (stored != computed)
            report.Add(SalvageFaultKind.ChecksumMismatch, null, end, $"stream CRC32 0x{stored:X8} stored, 0x{computed:X8} computed");
        if (stream.Length > end + CrcLength)
            report.Add(SalvageFaultKind.BadSectionBounds, null, end + CrcLength, $"{stream.Length - end - CrcLength} bytes after the stream CRC32");
    }

    private sealed record V6Place(SectionKind Kind, long Start, long Stored, SectionCompression Compression, uint Crc);

    private static SalvagedContainer ReadV6(ReadOnlySpan<byte> file, IdbMagic magic, SalvageReport report)
    {
        if (file.Length < V6HeaderEnd)
        {
            report.Add(SalvageFaultKind.Truncated, null, file.Length, "file ends inside the v6 header");
            return new SalvagedContainer { Magic = magic, Version = HeaderVersion.V6 };
        }
        if (BinaryPrimitives.ReadUInt32LittleEndian(file[0x68..]) > 0)
            report.Add(SalvageFaultKind.NotKept, null, 0x68, "snapshot records and the description are not written to a rebuilt database");
        var places = new List<V6Place>();
        long previousEnd = V6HeaderEnd;
        foreach (var kind in FileOrder)
        {
            int field = kind == SectionKind.Id2 ? 0x4C : HeaderReader.V6SectionOffsets[(int)kind];
            int crcField = kind == SectionKind.Id2 ? 0x54 : 0x38 + 4 * (int)kind;
            ulong offset = BinaryPrimitives.ReadUInt64LittleEndian(file[field..]);
            if (offset == 0)
                continue;
            if (FindV6Section(file, kind, offset, previousEnd, BinaryPrimitives.ReadUInt32LittleEndian(file[crcField..]), report) is not { } place)
                continue;
            places.Add(place);
            previousEnd = place.Start + Math.Min(place.Stored, file.Length - place.Start);
        }
        // Sections are back to back (spec: Section header): a stored length is cut or extended to the next section's header.
        places.Sort((x, y) => x.Start.CompareTo(y.Start));
        for (int i = 0; i + 1 < places.Count; i++)
        {
            long limit = places[i + 1].Start - 9 - places[i].Start;
            if (places[i].Stored > limit)
            {
                report.Add(SalvageFaultKind.BadSectionBounds, places[i].Kind, places[i].Start - 8, $"stored length 0x{places[i].Stored:X} runs into the {places[i + 1].Kind} section; cut to 0x{limit:X}");
                places[i] = places[i] with { Stored = limit };
            }
            else if (places[i].Stored < limit && places[i].Compression == SectionCompression.None)
            {
                report.Add(SalvageFaultKind.BadSectionBounds, places[i].Kind, places[i].Start - 8, $"stored length 0x{places[i].Stored:X} ends 0x{limit - places[i].Stored:X} bytes before the {places[i + 1].Kind} section; extended to it");
                places[i] = places[i] with { Stored = limit };
            }
        }
        var result = new SalvagedContainer
        {
            Magic = magic,
            Version = HeaderVersion.V6,
            Compression = places.Exists(p => p.Compression == SectionCompression.Zlib) ? SectionCompression.Zlib : SectionCompression.None,
        };
        foreach (var place in places)
            result.Sections[(int)place.Kind] = ReadV6Section(file, place, report);
        return result;
    }

    // Where a section's data is: at its stated offset when the section header there is plausible, else at its magic after the previous section.
    private static V6Place? FindV6Section(ReadOnlySpan<byte> file, SectionKind kind, ulong offset, long previousEnd, uint crc, SalvageReport report)
    {
        if (offset >= V6HeaderEnd && offset + 9 <= (ulong)file.Length)
        {
            var compression = (SectionCompression)file[(int)offset];
            long stored = (long)Math.Min(BinaryPrimitives.ReadUInt64LittleEndian(file[((int)offset + 1)..]), long.MaxValue);
            long start = (long)offset + 9;
            bool magicOk = compression == SectionCompression.Zlib ? file[(int)start..].StartsWith((ReadOnlySpan<byte>)[0x78]) : HasMagic(file, start, kind);
            if (compression is SectionCompression.None or SectionCompression.Zlib && (magicOk || (start >= previousEnd && stored > 0 && stored <= file.Length - start)))
            {
                if (!magicOk)
                    report.Add(SalvageFaultKind.BadMagic, kind, start, "no section magic; stated bounds used");
                return new V6Place(kind, start, stored, compression, crc);
            }
        }
        long found = FindMagic(file, previousEnd, kind);
        report.Add(SalvageFaultKind.BadSectionBounds, kind, offset > long.MaxValue ? -1 : (long)offset,
            found < 9 ? "bad section offset and no section magic after the previous section; section lost" : $"bad section offset; section magic found at 0x{found:X}");
        if (found < 9)
            return null;
        return new V6Place(kind, found, BinaryPrimitives.ReadInt64LittleEndian(file[(int)(found - 8)..]), SectionCompression.None, crc);
    }

    private static byte[] ReadV6Section(ReadOnlySpan<byte> file, V6Place place, SalvageReport report)
    {
        long start = place.Start;
        long stored = place.Stored;
        long available = file.Length - start;
        if (stored <= 0 || stored > available)
        {
            long limit = place.Compression == SectionCompression.None ? GetSelfLength(file[(int)start..], place.Kind) : 0;
            report.Add(stored > available ? SalvageFaultKind.Truncated : SalvageFaultKind.BadSectionBounds, place.Kind, start - 8,
                $"stored length 0x{stored:X}, 0x{available:X} bytes left in the file");
            stored = limit > 0 ? Math.Min(available, limit) : available;
        }
        var bytes = file.Slice((int)start, (int)stored);
        uint computed = Crc32.HashToUInt32(bytes);
        if (computed != place.Crc)
            report.Add(SalvageFaultKind.ChecksumMismatch, place.Kind, start, $"section CRC32 0x{place.Crc:X8} stored, 0x{computed:X8} computed");
        return place.Compression == SectionCompression.Zlib ? DecodeZlib(bytes, place.Kind, start, report) : bytes.ToArray();
    }

    /// <summary>Length the section's own header gives (ID0 not included); 0 when it gives none.</summary>
    private static long GetSelfLength(ReadOnlySpan<byte> data, SectionKind kind)
    {
        if (kind is SectionKind.Id1 or SectionKind.Nam && data.Length >= 0x18)
            return (long)BinaryPrimitives.ReadUInt32LittleEndian(data[0x10..]) * 0x2000;
        return 0;
    }

    public static bool HasMagic(ReadOnlySpan<byte> data, long at, SectionKind kind)
    {
        if (at < 0 || at > data.Length)
            return false;
        var rest = data[(int)at..];
        return kind switch
        {
            SectionKind.Id0 => rest.Length > 0x1C && (rest[0x13..].StartsWith("B-tree v"u8) || rest[0x0D..].StartsWith("B-tree v 1.5"u8)),
            SectionKind.Id1 or SectionKind.Nam => rest.StartsWith("VA*\0"u8) || (rest.Length >= 4 && rest[..2].SequenceEqual("Va"u8) && rest[2] is >= (byte)'0' and <= (byte)'4' && rest[3] == 0),
            SectionKind.Til => rest.StartsWith("IDATIL"u8),
            SectionKind.Id2 => rest.StartsWith("IDAS\x1D"u8),
            _ => false,
        };
    }

    private static long FindMagic(ReadOnlySpan<byte> data, long from, SectionKind kind)
    {
        for (long at = Math.Max(from, 0); at < data.Length; at++)
        {
            if (HasMagic(data, at, kind))
                return at;
        }
        return -1;
    }
}
