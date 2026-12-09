using System.Buffers;
using System.Buffers.Binary;
using IdbParser.Database;
using IdbParser.Til;

namespace IdbParser.Salvage;

/// <summary>
/// Checks ID1, NAM, ID2 and TIL against their specs (spec: ID1, NAM, ID2, TIL) and writes each
/// again from the parts that read, using a database with the salvaged ID0 for names and segments.
/// </summary>
internal static class SectionSalvage
{
    private const int PageSize = 0x2000;
    private const uint VaStarVersion = 3;
    private const uint VaStarUnknown0C = 0x800;
    private const int Id1RangesOffset = 0x14;

    public static byte[] SalvageId1(byte[]? data, IdbFile context, SalvageReport report, out FlagRange[] ranges)
    {
        const SectionKind kind = SectionKind.Id1;
        int word = context.Header.WordSize;
        ranges = [];
        if (data is null || data.Length < Id1RangesOffset)
        {
            report.Add(SalvageFaultKind.SectionMissing, kind, 0, "no readable ID1 header; ranges taken from the segments, flags lost");
            report.SetOutcome(kind, SectionOutcome.Rebuilt);
            return WriteId1(GetSegmentRanges(context, report), word, [], out ranges);
        }
        bool changed = false;
        if (!data.AsSpan().StartsWith("VA*\0"u8))
        {
            report.Add(SalvageFaultKind.BadMagic, kind, 0, "no VA* magic; header fields read anyway");
            changed = true;
        }
        if (BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(4)) != VaStarVersion || BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(0xC)) != VaStarUnknown0C)
        {
            report.Add(SalvageFaultKind.BadHeaderField, kind, 4, "VA* fields 0x04/0x0C are not 3/0x800");
            changed = true;
        }
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(8));
        int fit = (PageSize - Id1RangesOffset) / (2 * word);
        var list = new List<(ulong Start, ulong End)>();
        ulong previousEnd = 0;
        for (int i = 0; i < Math.Min(count, (uint)fit); i++)
        {
            int at = Id1RangesOffset + 2 * word * i;
            if (at + 2 * word > data.Length)
                break;
            ulong start = ReadWord(data, at, word);
            ulong end = ReadWord(data, at + word, word);
            if (end <= start || start < previousEnd || end - start > int.MaxValue / 4)
            {
                report.Add(SalvageFaultKind.BadEntry, kind, at, $"range {i} 0x{start:X}-0x{end:X} empty, out of order or too long; it and later ranges dropped");
                changed = true;
                break;
            }
            list.Add((start, end));
            previousEnd = end;
        }
        if (count > fit)
        {
            report.Add(SalvageFaultKind.BadHeaderField, kind, 8, $"range count {count} exceeds the header page");
            changed = true;
        }
        if (list.Count == 0 && count > 0)
        {
            report.Add(SalvageFaultKind.BadSectionHeader, kind, 8, "no readable range; ranges taken from the segments, flags lost");
            report.SetOutcome(kind, SectionOutcome.Rebuilt);
            return WriteId1(GetSegmentRanges(context, report), word, [], out ranges);
        }
        long needed = PageSize + list.Sum(r => (long)(r.End - r.Start)) * 4;
        long pages = (needed + PageSize - 1) / PageSize;
        if (data.Length < needed)
        {
            report.Add(SalvageFaultKind.Truncated, kind, data.Length, $"0x{needed - data.Length:X} bytes of flags missing; zero flags written for them");
            changed = true;
        }
        if (BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(0x10)) != pages || data.Length != pages * PageSize)
        {
            report.Add(SalvageFaultKind.BadHeaderField, kind, 0x10, $"page count {BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(0x10))} and length 0x{data.Length:X}, the ranges need {pages} pages");
            changed = true;
        }
        var flags = new uint[(needed - PageSize) / 4];
        int available = (int)Math.Clamp(data.Length - PageSize, 0, flags.Length * 4L);
        Buffer.BlockCopy(data, PageSize, flags, 0, available);
        if (TrimPastSegments(list, ref flags, context, report))
            changed = true;
        if (ClearOrphanFunctionStarts(flags, list, context, report))
            changed = true;
        report.SetOutcome(kind, changed ? SectionOutcome.Repaired : SectionOutcome.Intact);
        return changed ? WriteId1(list, word, flags, out ranges) : KeepId1(data, list, out ranges);
    }

    // A last range ending past every segment is damaged: its tail of zero flags is cut, which gives
    // those addresses back to the ID2 ranges.
    private static bool TrimPastSegments(List<(ulong Start, ulong End)> list, ref uint[] flags, IdbFile context, SalvageReport report)
    {
        var segments = GetSegmentRanges(context, report);
        if (list.Count == 0 || segments.Count == 0 || list[^1].End <= segments[^1].End)
            return false;
        var (start, end) = list[^1];
        long first = flags.Length - (long)(end - start);
        long keep = flags.Length;
        while (keep > first + 1 && flags[keep - 1] == 0)
            keep--;
        ulong newEnd = start + (ulong)(keep - first);
        report.Add(SalvageFaultKind.Inconsistent, SectionKind.Id1, Id1RangesOffset + (list.Count - 1) * 2L * context.Header.WordSize,
            $"range 0x{start:X}-0x{end:X} ends past the last segment (0x{segments[^1].End:X}); cut to 0x{newEnd:X}");
        list[^1] = (start, newEnd);
        Array.Resize(ref flags, (int)keep);
        return true;
    }

    // A function start flag with no function record in ID0: IDA drops the function ("missing function object").
    private static bool ClearOrphanFunctionStarts(uint[] flags, List<(ulong Start, ulong End)> list, IdbFile context, SalvageReport report)
    {
        var starts = new HashSet<ulong>();
        try
        {
            foreach (var chunk in context.Functions)
                starts.Add(chunk.Start);
        }
        catch (Exception e) when (e is InvalidDataException or ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            report.Add(SalvageFaultKind.TableUnreadable, SectionKind.Id0, 0, $"functions: {e.Message}; function start flags not checked");
            return false;
        }
        int cleared = 0;
        long index = 0;
        foreach (var (start, end) in list)
        {
            for (ulong ea = start; ea < end && index < flags.Length; ea++, index++)
            {
                uint f = flags[index];
                if (ByteFlags.IsCode(f) && (f & ByteFlags.FunctionStart) != 0 && !starts.Contains(ea))
                {
                    flags[index] = f & ~ByteFlags.FunctionStart;
                    if (cleared++ < 16)
                        report.Add(SalvageFaultKind.Inconsistent, SectionKind.Id1, PageSize + index * 4, $"function start flag at 0x{ea:X} has no function record; flag cleared");
                }
            }
        }
        if (cleared > 16)
            report.Add(SalvageFaultKind.Inconsistent, SectionKind.Id1, PageSize, $"{cleared - 16} more function start flags with no function record cleared");
        return cleared > 0;
    }

    private static byte[] KeepId1(byte[] data, List<(ulong Start, ulong End)> list, out FlagRange[] ranges)
    {
        ranges = ToFlagRanges(list);
        return data;
    }

    private static FlagRange[] ToFlagRanges(List<(ulong Start, ulong End)> list)
    {
        var ranges = new FlagRange[list.Count];
        long offset = PageSize;
        for (int i = 0; i < list.Count; i++)
        {
            ranges[i] = new FlagRange(list[i].Start, list[i].End, offset);
            offset += (long)(list[i].End - list[i].Start) * 4;
        }
        return ranges;
    }

    private static byte[] WriteId1(List<(ulong Start, ulong End)> list, int word, uint[] flags, out FlagRange[] ranges)
    {
        ranges = ToFlagRanges(list);
        var output = new ArrayBufferWriter<byte>();
        var header = new Id1Header(FlagTable.VaStarMagic, VaStarVersion, (uint)ranges.Length, VaStarUnknown0C, 0, 0);
        var writer = new Id1Writer(output, word, header, ranges);
        long total = list.Sum(r => (long)(r.End - r.Start));
        if (flags.Length == total)
        {
            writer.WriteFlags(flags);
        }
        else
        {
            var zero = new uint[4096];
            for (long done = 0; done < total; done += zero.Length)
                writer.WriteFlags(zero.AsSpan(0, (int)Math.Min(zero.Length, total - done)));
        }
        writer.Finish([]);
        return output.WrittenSpan.ToArray();
    }

    private static List<(ulong Start, ulong End)> GetSegmentRanges(IdbFile context, SalvageReport report)
    {
        var list = new List<(ulong Start, ulong End)>();
        try
        {
            foreach (var segment in context.Segments)
            {
                if (segment.End > segment.Start)
                    list.Add((segment.Start, segment.End));
            }
        }
        catch (Exception e) when (e is InvalidDataException or ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            report.Add(SalvageFaultKind.TableUnreadable, SectionKind.Id0, 0, $"segments: {e.Message}");
        }
        list.Sort();
        var merged = new List<(ulong Start, ulong End)>();
        foreach (var range in list)
        {
            if (merged.Count > 0 && range.Start <= merged[^1].End)
                merged[^1] = (merged[^1].Start, Math.Max(merged[^1].End, range.End));
            else
                merged.Add(range);
        }
        return merged;
    }

    /// <summary>NAM from the stored addresses that are sorted and named in ID0; from the ID0 names when the stored list is unreadable.</summary>
    public static byte[] SalvageNam(byte[]? data, IdbFile context, SalvageReport report)
    {
        const SectionKind kind = SectionKind.Nam;
        int word = context.Header.WordSize;
        var named = GetNamedAddresses(context);
        List<ulong>? kept = null;
        if (data is null || data.Length < PageSize)
        {
            report.Add(SalvageFaultKind.SectionMissing, kind, 0, "no readable NAM header; addresses taken from the ID0 names");
        }
        else if (!data.AsSpan().StartsWith("VA*\0"u8))
        {
            report.Add(SalvageFaultKind.BadMagic, kind, 0, "no VA* magic; addresses taken from the ID0 names");
        }
        else
        {
            ulong stored = ReadWord(data, 0x14 + word, word);
            ulong count = word == 8 ? stored / 2 : stored;
            ulong fits = (ulong)(data.Length - PageSize) / (ulong)word;
            if (count > fits)
            {
                report.Add(SalvageFaultKind.BadHeaderField, kind, 0x14 + word, $"address count {count} exceeds the {fits} the section holds");
                count = fits;
            }
            kept = [];
            int dropped = 0;
            for (ulong i = 0; i < count; i++)
            {
                ulong ea = ReadWord(data, PageSize + (int)i * word, word);
                if ((kept.Count > 0 && ea <= kept[^1]) || !named.Contains(ea))
                    dropped++;
                else
                    kept.Add(ea);
            }
            if (dropped > 0)
                report.Add(SalvageFaultKind.Inconsistent, kind, PageSize, $"{dropped} addresses out of order or with no name in ID0 dropped");
            int missing = named.Count(ea => kept.BinarySearch(ea) < 0);
            if (missing > 0)
            {
                report.Add(SalvageFaultKind.Inconsistent, kind, PageSize, $"{missing} named addresses in ID0 not listed; added");
                kept = null;
            }
        }
        var addresses = kept ?? [.. named.Order()];
        var output = new ArrayBufferWriter<byte>();
        var header = new NamHeader(NameTable.VaStarMagic, VaStarVersion, 0, VaStarUnknown0C, 0, 0, 0, PageSize, 0);
        var writer = new NamWriter(output, word, header, addresses.Count);
        writer.WriteAddresses(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(addresses));
        writer.Finish();
        byte[] result = output.WrittenSpan.ToArray();
        bool same = data is not null && result.AsSpan().SequenceEqual(data);
        report.SetOutcome(kind, same ? SectionOutcome.Intact : report.HasFault(SalvageFaultKind.SectionMissing, kind) || report.HasFault(SalvageFaultKind.BadMagic, kind) ? SectionOutcome.Rebuilt : SectionOutcome.Repaired);
        if (!same && !report.Faults.Any(f => f.Section == kind))
            report.Add(SalvageFaultKind.BadSectionHeader, kind, 0, "header fields or padding differ from the addresses; written again");
        return result;
    }

    // Addresses whose node has a name: key '.' + node id + 'N' on a non-internal node (spec: netnode keys, Names).
    private static HashSet<ulong> GetNamedAddresses(IdbFile context)
    {
        int word = context.Header.WordSize;
        ulong delta = GetNetDelta(context);
        ulong internalBase = context.Netnodes.InternalNodeBase;
        var result = new HashSet<ulong>();
        foreach (var record in context.Id0.EnumeratePrefix("."u8))
        {
            var key = record.Key;
            if (key.Length != word + 2 || key[^1] != (byte)'N')
                continue;
            ulong node = word == 8 ? BinaryPrimitives.ReadUInt64BigEndian(key[1..]) : BinaryPrimitives.ReadUInt32BigEndian(key[1..]);
            if (node >= internalBase)
                continue;
            result.Add((node - delta) & context.Netnodes.WordMask);
        }
        return result;
    }

    // Without the Root Node the address of a node is its own id, as in every sample (spec: netnode keys).
    private static ulong GetNetDelta(IdbFile context)
    {
        try
        {
            return context.Info.NetDelta;
        }
        catch (InvalidDataException)
        {
            return 0;
        }
    }

    /// <summary>ID2 from the ranges and entries that read in order, inside a range, and not overlapping ID1.</summary>
    public static byte[]? SalvageId2(byte[]? data, IdbFile context, FlagRange[] id1Ranges, SalvageReport report)
    {
        const SectionKind kind = SectionKind.Id2;
        if (data is null)
            return WriteEmptyId2(context, id1Ranges, report);
        int before = report.Faults.Count;
        if (!data.AsSpan().StartsWith((ReadOnlySpan<byte>)[(byte)'I', (byte)'D', (byte)'A', (byte)'S', 0x1D, 0xA5, 0x55, 0x55, 0x00]))
            report.Add(SalvageFaultKind.BadMagic, kind, 0, "bad ID2 magic; read anyway");
        int word = context.Header.WordSize;
        var reader = new PackedReader(data.AsSpan(Math.Min(9, data.Length)));
        int faultsBefore = report.Faults.Count;
        var first = ReadRanges(ref reader, word, id1Ranges, report, 1);
        bool rebuilt = report.Faults.Count > faultsBefore;
        if (rebuilt)
        {
            // List 1 is the segment space outside ID1 (spec: ID2 sparse flags); IDA reports gaps as missed ranges.
            first = GetUncoveredRanges(GetSegmentRanges(context, report), id1Ranges);
            report.Add(SalvageFaultKind.BadEntry, kind, 9, $"range list 1 rebuilt from the segments: {first.Count} ranges");
        }
        var second = ReadRanges(ref reader, word, id1Ranges, report, 2);
        int entriesAt = 9 + reader.Position;
        var read = ReadEntries(data, entriesAt, word, first, second);
        if (rebuilt)
        {
            // The range lists were damaged, so the entries may not start where the reader stopped:
            // take the first start whose entries all read and end at the terminator with no bytes left.
            for (int at = 9; at < Math.Min(data.Length, entriesAt + 0x100); at++)
            {
                var candidate = ReadEntries(data, at, word, first, second);
                if (candidate.EndsAtTerminator && candidate.Entries.Count > read.Entries.Count)
                {
                    read = candidate;
                    report.Add(SalvageFaultKind.BadEntry, kind, at, $"entries read from 0x{at:X}: {candidate.Entries.Count} entries");
                    break;
                }
            }
        }
        foreach (var (at, detail) in read.Errors)
            report.Add(at < 0 ? SalvageFaultKind.Truncated : SalvageFaultKind.BadEntry, kind, Math.Abs(at), detail);
        var entries = read.Entries;
        int dropped = read.Dropped;
        bool terminated = read.Terminated;
        if (dropped > 0)
            report.Add(SalvageFaultKind.BadEntry, kind, 9, $"{dropped} entries outside the ranges or sized but not an item head; dropped");
        if (!terminated)
            report.Add(SalvageFaultKind.Truncated, kind, data.Length, "no end entry (address all ones)");
        if (report.Faults.Count == before)
        {
            report.SetOutcome(kind, SectionOutcome.Intact);
            return data;
        }
        var output = new ArrayBufferWriter<byte>();
        var writer = new Id2Writer(output, word, first.ToArray(), second.ToArray());
        foreach (var entry in entries)
            writer.Add(entry);
        writer.Finish();
        report.SetOutcome(kind, SectionOutcome.Repaired);
        return output.WrittenSpan.ToArray();
    }

    private static List<AddressRange> ReadRanges(ref PackedReader reader, int word, FlagRange[] id1Ranges, SalvageReport report, int list)
    {
        const SectionKind kind = SectionKind.Id2;
        var ranges = new List<AddressRange>();
        int at = 9 + reader.Position;
        try
        {
            uint count = reader.ReadDd();
            if (count > reader.Remaining / 2)
            {
                report.Add(SalvageFaultKind.BadHeaderField, kind, at, $"range list {list}: count {count} exceeds the section; list dropped");
                return ranges;
            }
            ulong address = 0;
            for (uint i = 0; i < count; i++)
            {
                ulong start = address + reader.ReadEa(word);
                address = start + reader.ReadEa(word);
                if (address <= start || (ranges.Count > 0 && start < ranges[^1].End) || OverlapsId1(id1Ranges, start, address))
                {
                    report.Add(SalvageFaultKind.BadEntry, kind, at, $"range list {list}: range 0x{start:X}-0x{address:X} empty, out of order or overlapping ID1; dropped");
                    continue;
                }
                ranges.Add(new AddressRange(start, address));
            }
        }
        catch (Exception e) when (e is IndexOutOfRangeException or ArgumentOutOfRangeException or InvalidDataException)
        {
            report.Add(SalvageFaultKind.Truncated, kind, at, $"range list {list} runs past the section end");
        }
        return ranges;
    }

    // Segment space outside ID1 needs an ID2 range, else IDA reports it as missed ranges.
    private static byte[]? WriteEmptyId2(IdbFile context, FlagRange[] id1Ranges, SalvageReport report)
    {
        var ranges = GetUncoveredRanges(GetSegmentRanges(context, report), id1Ranges);
        if (ranges.Count == 0)
            return null;
        var output = new ArrayBufferWriter<byte>();
        var writer = new Id2Writer(output, context.Header.WordSize, ranges.ToArray(), []);
        writer.Finish();
        report.Add(SalvageFaultKind.SectionMissing, SectionKind.Id2, 0, $"ID2 written with {ranges.Count} ranges of the segments outside ID1 and no flags");
        report.SetOutcome(SectionKind.Id2, SectionOutcome.Rebuilt);
        return output.WrittenSpan.ToArray();
    }

    private sealed record Id2Entries(List<SparseFlags> Entries, int Dropped, bool Terminated, bool EndsAtTerminator, List<(int At, string Detail)> Errors);

    /// <summary>Reads ID2 entries from <paramref name="offset"/>; an error with a negative offset is a truncation.</summary>
    private static Id2Entries ReadEntries(byte[] data, int offset, int word, List<AddressRange> first, List<AddressRange> second)
    {
        ulong mask = word == 8 ? ulong.MaxValue : uint.MaxValue;
        var reader = new PackedReader(data.AsSpan(offset));
        var entries = new List<SparseFlags>();
        var errors = new List<(int At, string Detail)>();
        ulong address = 0;
        bool terminated = false;
        int dropped = 0;
        while (!reader.IsAtEnd)
        {
            int at = offset + reader.Position;
            ulong ea;
            uint flags;
            ulong length;
            try
            {
                ea = (address + reader.ReadEa(word)) & mask;
                if (ea == mask)
                {
                    terminated = true;
                    break;
                }
                flags = reader.ReadDd();
                length = reader.ReadEa(word);
            }
            catch (Exception e) when (e is IndexOutOfRangeException or ArgumentOutOfRangeException or InvalidDataException)
            {
                errors.Add((-at, "entry runs past the section end"));
                break;
            }
            if (ea <= address && entries.Count > 0)
            {
                errors.Add((at, $"entry at 0x{ea:X} out of order; it and later entries dropped"));
                break;
            }
            address = ea;
            bool inRange = IsInside(first, ea) || IsInside(second, ea);
            if (!inRange || (length > 0 && !ByteFlags.IsHead(flags)))
            {
                dropped++;
                continue;
            }
            entries.Add(new SparseFlags(ea, flags, length));
        }
        bool endsAtTerminator = terminated && reader.IsAtEnd && dropped == 0 && errors.Count == 0;
        return new Id2Entries(entries, dropped, terminated, endsAtTerminator, errors);
    }

    private static List<AddressRange> GetUncoveredRanges(List<(ulong Start, ulong End)> segments, FlagRange[] id1Ranges)
    {
        var ranges = new List<AddressRange>();
        var covered = id1Ranges.OrderBy(r => r.Start).ToArray();
        foreach (var (start, end) in segments)
        {
            ulong at = start;
            foreach (var range in covered)
            {
                if (range.End <= at || range.Start >= end)
                    continue;
                if (range.Start > at)
                    ranges.Add(new AddressRange(at, range.Start));
                at = Math.Max(at, range.End);
            }
            if (at < end)
                ranges.Add(new AddressRange(at, end));
        }
        return ranges;
    }

    private static bool IsInside(List<AddressRange> ranges, ulong ea) => ranges.Exists(r => ea >= r.Start && ea < r.End);

    private static bool OverlapsId1(FlagRange[] ranges, ulong start, ulong end) => Array.Exists(ranges, r => start < r.End && r.Start < end);

    /// <summary>TIL from its header and the bucket entries that read; null when the header is unreadable.</summary>
    public static unsafe byte[]? SalvageTil(byte[]? data, SalvageReport report)
    {
        const SectionKind kind = SectionKind.Til;
        if (data is null)
            return null;
        if (TryReadTil(data))
        {
            report.SetOutcome(kind, SectionOutcome.Intact);
            return data;
        }
        if (data.Length < 0x20)
        {
            report.Add(SalvageFaultKind.Truncated, kind, data.Length, $"TIL of {data.Length} bytes has no complete header; TIL lost");
            report.SetOutcome(kind, SectionOutcome.Lost);
            return null;
        }
        byte[] copy = (byte[])data.Clone();
        if (!copy.AsSpan().StartsWith("IDATIL"u8))
        {
            report.Add(SalvageFaultKind.BadMagic, kind, 0, "no IDATIL magic; read anyway");
            "IDATIL"u8.CopyTo(copy);
        }
        TilHeader header;
        try
        {
            header = TilHeader.Read(copy);
        }
        catch (Exception e) when (e is InvalidDataException or NotSupportedException or ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            if (copy.Length < 10)
            {
                report.Add(SalvageFaultKind.Truncated, kind, copy.Length, "TIL header incomplete; TIL lost");
                report.SetOutcome(kind, SectionOutcome.Lost);
                return null;
            }
            report.Add(SalvageFaultKind.BadHeaderField, kind, 6, $"{e.Message}; format set to 0x12");
            BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(6), 0x12);
            try
            {
                header = TilHeader.Read(copy);
            }
            catch (Exception again) when (again is InvalidDataException or NotSupportedException or ArgumentOutOfRangeException or IndexOutOfRangeException)
            {
                report.Add(SalvageFaultKind.BadSectionHeader, kind, 0, $"TIL header unreadable ({again.Message}); TIL lost");
                report.SetOutcome(kind, SectionOutcome.Lost);
                return null;
            }
        }
        if ((header.Flags & TilFlags.Zip) != 0)
        {
            report.Add(SalvageFaultKind.BadSectionHeader, kind, 0, "zipped TIL buckets are not salvaged; TIL lost");
            report.SetOutcome(kind, SectionOutcome.Lost);
            return null;
        }
        bool wide = header.Format >= 0x12;
        int pos = header.Length;
        var output = new ArrayBufferWriter<byte>();
        BufferWriting.WriteBytes(output, copy.AsSpan(0, header.Length));
        CopyBucket(copy, ref pos, wide, false, "symbol", output, report);
        if ((header.Flags & TilFlags.Ordinals) != 0)
        {
            uint next = pos + 4 <= copy.Length ? BinaryPrimitives.ReadUInt32LittleEndian(copy.AsSpan(pos)) : 0;
            pos += 4;
            WriteU32(output, next);
            if ((header.Flags & TilFlags.Aliases) != 0 && next != 0)
            {
                while (pos + 4 <= copy.Length)
                {
                    uint source = BinaryPrimitives.ReadUInt32LittleEndian(copy.AsSpan(pos));
                    pos += 4;
                    WriteU32(output, source);
                    if (source == uint.MaxValue)
                        break;
                    WriteU32(output, pos + 4 <= copy.Length ? BinaryPrimitives.ReadUInt32LittleEndian(copy.AsSpan(pos)) : 0);
                    pos += 4;
                }
            }
        }
        CopyBucket(copy, ref pos, wide, false, "type", output, report);
        if ((header.Flags & TilFlags.Macros) != 0)
            CopyBucket(copy, ref pos, wide, true, "macro", output, report);
        report.SetOutcome(kind, SectionOutcome.Repaired);
        return output.WrittenSpan.ToArray();
    }

    private static bool TryReadTil(byte[] data)
    {
        try
        {
            var til = TilFile.FromPinnedBytes(data);
            foreach (var bucket in new[] { til.Symbols, til.Types, til.Macros })
            {
                if (bucket.Count > 0 && bucket.GetReadablePrefix(bucket.Count, out int count) != bucket.Size | count != bucket.Count)
                    return false;
            }
            return til.Length == data.Length;
        }
        catch (Exception e) when (e is InvalidDataException or NotSupportedException or ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            return false;
        }
    }

    // Copies the entries of one bucket that read, with the count and length fixed to match them.
    private static unsafe void CopyBucket(byte[] data, ref int pos, bool wide, bool isMacros, string name, ArrayBufferWriter<byte> output, SalvageReport report)
    {
        const SectionKind kind = SectionKind.Til;
        if (pos + 8 > data.Length)
        {
            report.Add(SalvageFaultKind.Truncated, kind, pos, $"{name} bucket missing; written empty");
            WriteU32(output, 0);
            WriteU32(output, 0);
            pos = data.Length;
            return;
        }
        int start = pos;
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos));
        uint size = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos + 4));
        pos += 8;
        int available = data.Length - pos;
        int length = (int)Math.Min(size, (uint)available);
        byte[] bytes = GC.AllocateArray<byte>(length, pinned: true);
        data.AsSpan(pos, length).CopyTo(bytes);
        int readable;
        int read;
        fixed (byte* p = bytes)
        {
            var bucket = new TilBucket(p, length, (int)Math.Min(count, (uint)length), wide, isMacros);
            readable = bucket.GetReadablePrefix((int)Math.Min(count, int.MaxValue), out read);
        }
        if (read != count || readable != size)
            report.Add(SalvageFaultKind.BadEntry, kind, start, $"{name} bucket states {count} entries in 0x{size:X} bytes; {read} entries in 0x{readable:X} bytes read");
        WriteU32(output, (uint)read);
        WriteU32(output, (uint)readable);
        BufferWriting.WriteBytes(output, bytes.AsSpan(0, readable));
        // A stated length past the end is not trusted for where the next bucket starts.
        pos += size <= (uint)available ? (int)size : readable;
    }

    private static void WriteU32(ArrayBufferWriter<byte> output, uint value)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(output.GetSpan(4), value);
        output.Advance(4);
    }

    private static ulong ReadWord(byte[] data, int at, int word) => word == 8
        ? BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(at))
        : BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at));
}
