using System.Buffers.Binary;
using System.IO.Hashing;

namespace IdbParser.Tests;

/// <summary>Damage class of a corrupt fixture, numbered as in the repair survey.</summary>
public enum DamageClass
{
    Truncation = 1,
    Checksum,
    SizeFields,
    Id0Tree,
    Id2,
    Nam,
    Til,
    CrossSection,
    Compression,
}

/// <summary>A damaged copy of one base fixture.</summary>
public sealed record CorruptFixture(string Name, string Base, DamageClass Class, Func<FixtureBytes, byte[]> Apply)
{
    public override string ToString() => Name;

    public byte[] Create() => Apply(new FixtureBytes(CorruptFixtures.GetBasePath(Base)));
}

/// <summary>Bytes of a base fixture with the offsets of its header fields and sections.</summary>
public sealed class FixtureBytes
{
    public FixtureBytes(string path)
    {
        Bytes = File.ReadAllBytes(path);
        using var idb = IdbFile.Open(path);
        Header = idb.Header;
        PageSize = idb.Id0.PageSize;
    }

    public byte[] Bytes { get; }
    public IdbHeader Header { get; }
    public int PageSize { get; }
    public bool IsV910 => Header.Version == HeaderVersion.V910;

    /// <summary>File offset of the first decoded byte of an uncompressed section.</summary>
    public long GetSectionStart(SectionKind kind) => (IsV910 ? Header.StreamOffset : 0) + Header.GetSection(kind).DataOffset;

    public long GetSectionLength(SectionKind kind) => Header.GetSection(kind).StoredLength;

    public long GetSectionMiddle(SectionKind kind) => GetSectionStart(kind) + GetSectionLength(kind) / 2;

    /// <summary>File offset of the u64 that holds the section's stored length (v6) or size (v910).</summary>
    public int GetLengthField(SectionKind kind) => IsV910
        ? 0x21 + 8 * (int)kind
        : checked((int)GetSectionStart(kind) - 8);

    /// <summary>File offset of the v6 header field with the section's header offset.</summary>
    public static int GetOffsetField(SectionKind kind) => kind switch
    {
        SectionKind.Id0 => 0x06,
        SectionKind.Id1 => 0x0E,
        SectionKind.Nam => 0x20,
        SectionKind.Seg => 0x28,
        SectionKind.Til => 0x30,
        _ => 0x4C,
    };

    public byte[] Truncate(long length) => Bytes[..checked((int)length)];

    public byte[] Xor(long offset, int count = 1, byte mask = 0xFF)
    {
        byte[] copy = (byte[])Bytes.Clone();
        for (int i = 0; i < count; i++)
            copy[offset + i] ^= mask;
        return copy;
    }

    public byte[] SetU16(long offset, ushort value) => Patch(copy => BinaryPrimitives.WriteUInt16LittleEndian(copy.AsSpan(checked((int)offset)), value));

    public byte[] SetU32(long offset, uint value) => Patch(copy => BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(checked((int)offset)), value));

    public byte[] SetU64(long offset, ulong value) => Patch(copy => BinaryPrimitives.WriteUInt64LittleEndian(copy.AsSpan(checked((int)offset)), value));

    public ulong GetU64(long offset) => BinaryPrimitives.ReadUInt64LittleEndian(Bytes.AsSpan(checked((int)offset)));

    public uint GetU32(long offset) => BinaryPrimitives.ReadUInt32LittleEndian(Bytes.AsSpan(checked((int)offset)));

    public ushort GetU16(long offset) => BinaryPrimitives.ReadUInt16LittleEndian(Bytes.AsSpan(checked((int)offset)));

    public byte[] Patch(Action<byte[]> change)
    {
        byte[] copy = (byte[])Bytes.Clone();
        change(copy);
        return copy;
    }

    /// <summary>File offset of byte <paramref name="offset"/> of ID0 page <paramref name="page"/>.</summary>
    public long GetPageOffset(uint page, int offset = 0) => GetSectionStart(SectionKind.Id0) + (long)page * PageSize + offset;

    /// <summary>File offset of the record of entry <paramref name="entry"/> on a B-tree 2.0 page.</summary>
    public long GetRecordOffset(uint page, int entry) =>
        GetPageOffset(page, GetU16(GetPageOffset(page, 6 + entry * 6 + 4)));

    /// <summary>Offsets in the TIL section of the bucket headers (count, then length), from the TIL header.</summary>
    public (long Symbols, long Types, long Macros) GetTilBuckets()
    {
        long at = GetSectionStart(SectionKind.Til) + 6;
        uint format = GetU32(at);
        at += 4;
        uint flags = format;
        if (format >= 0x10)
        {
            flags = GetU32(at);
            at += 4;
        }
        at += 1 + Bytes[at];
        at += 1 + Bytes[at];
        at += 6;
        if ((flags & 0x4) != 0)
            at += 3;
        if ((flags & 0x100) != 0)
            at += 1;
        long symbols = at;
        at += 8 + GetU32(at + 4);
        if ((flags & 0x10) != 0)
            at += 4;
        long types = at;
        at += 8 + GetU32(at + 4);
        return (symbols, types, at);
    }

    /// <summary>Recomputes the v910 stream CRC (uncompressed) or every v6 section CRC (uncompressed or not).</summary>
    public static byte[] FixChecksums(byte[] bytes, IdbHeader header)
    {
        if (header.Version == HeaderVersion.V910)
        {
            long end = bytes.Length - 4;
            uint crc = Crc32.HashToUInt32(bytes.AsSpan(checked((int)header.StreamOffset), checked((int)(end - header.StreamOffset))));
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(checked((int)end)), crc);
            return bytes;
        }
        foreach (var info in header.Sections)
        {
            if (!info.IsPresent)
                continue;
            int field = info.Kind == SectionKind.Id2 ? 0x54 : 0x38 + 4 * (int)info.Kind;
            long length = Math.Min(info.StoredLength, bytes.Length - info.DataOffset);
            uint crc = Crc32.HashToUInt32(bytes.AsSpan(checked((int)info.DataOffset), checked((int)length)));
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(field), crc);
        }
        return bytes;
    }

    public byte[] FixChecksums(byte[] bytes) => FixChecksums(bytes, Header);
}

/// <summary>
/// Damaged copies of the small databases in tests/fixtures/corrupt, made from tiny.c by IDA 9.3
/// (tiny-u: v910 uncompressed, tiny-z: v910 zstd, tiny-v6 and tiny-v6z: v6 packed from tiny-u's parts).
/// </summary>
public static class CorruptFixtures
{
    public const string U = "tiny-u.i64";
    public const string Z = "tiny-z.i64";
    public const string V6 = "tiny-v6.i64";
    public const string V6Z = "tiny-v6z.i64";

    public static string Folder => Path.Combine(AppContext.BaseDirectory, "fixtures", "corrupt");

    public static string GetBasePath(string name) => Path.Combine(Folder, name);

    public static IEnumerable<string> Bases() => [U, Z, V6, V6Z];

    public static IEnumerable<CorruptFixture> All() => [.. GetTruncations(), .. GetChecksums(), .. GetSizeFields(), .. GetTreeDamage(), .. GetId2Damage(),
        .. GetNamDamage(), .. GetTilDamage(), .. GetCrossSection(), .. GetCompression()];

    public static CorruptFixture Get(string name) => All().First(f => f.Name == name);

    private static IEnumerable<CorruptFixture> GetTruncations()
    {
        yield return new("u-trunc-header", U, DamageClass.Truncation, f => f.Truncate(0x40));
        yield return new("u-trunc-id0", U, DamageClass.Truncation, f => f.Truncate(f.GetSectionMiddle(SectionKind.Id0)));
        yield return new("u-trunc-id1", U, DamageClass.Truncation, f => f.Truncate(f.GetSectionMiddle(SectionKind.Id1)));
        yield return new("u-trunc-nam", U, DamageClass.Truncation, f => f.Truncate(f.GetSectionMiddle(SectionKind.Nam)));
        yield return new("u-trunc-til", U, DamageClass.Truncation, f => f.Truncate(f.GetSectionMiddle(SectionKind.Til)));
        yield return new("u-trunc-id2", U, DamageClass.Truncation, f => f.Truncate(f.GetSectionMiddle(SectionKind.Id2)));
        yield return new("u-trunc-crc", U, DamageClass.Truncation, f => f.Truncate(f.Bytes.Length - 2));
        yield return new("v6-trunc-header", V6, DamageClass.Truncation, f => f.Truncate(0x50));
        yield return new("v6-trunc-id0", V6, DamageClass.Truncation, f => f.Truncate(f.GetSectionMiddle(SectionKind.Id0)));
        yield return new("v6-trunc-til", V6, DamageClass.Truncation, f => f.Truncate(f.GetSectionMiddle(SectionKind.Til)));
        yield return new("v6-trunc-id2", V6, DamageClass.Truncation, f => f.Truncate(f.GetSectionMiddle(SectionKind.Id2)));
        yield return new("z-trunc-half", Z, DamageClass.Truncation, f => f.Truncate(f.Bytes.Length / 2));
        yield return new("v6z-trunc-id1", V6Z, DamageClass.Truncation, f => f.Truncate(f.GetSectionMiddle(SectionKind.Id1)));
    }

    private static IEnumerable<CorruptFixture> GetChecksums()
    {
        yield return new("u-bad-crc", U, DamageClass.Checksum, f => f.Xor(f.Bytes.Length - 1));
        yield return new("u-bad-magic", U, DamageClass.Checksum, f => f.SetU32(0, 0x33414449));
        yield return new("u-bad-signature", U, DamageClass.Checksum, f => f.Xor(0x1A));
        yield return new("u-bad-id0-magic", U, DamageClass.Checksum, f => f.Xor(f.GetSectionStart(SectionKind.Id0) + 0x1B, mask: 0x01));
        yield return new("uc-bad-id0-magic", U, DamageClass.Checksum, f => f.FixChecksums(f.Xor(f.GetSectionStart(SectionKind.Id0) + 0x1B, mask: 0x01)));
        yield return new("uc-bad-id1-magic", U, DamageClass.Checksum, f => f.FixChecksums(f.Xor(f.GetSectionStart(SectionKind.Id1), mask: 0x01)));
        yield return new("uc-bad-til-magic", U, DamageClass.Checksum, f => f.FixChecksums(f.Xor(f.GetSectionStart(SectionKind.Til), mask: 0x01)));
        yield return new("uc-bad-id2-magic", U, DamageClass.Checksum, f => f.FixChecksums(f.Xor(f.GetSectionStart(SectionKind.Id2), mask: 0x01)));
        yield return new("v6-bad-crc-id0", V6, DamageClass.Checksum, f => f.Xor(0x38));
        yield return new("v6-bad-crc-til", V6, DamageClass.Checksum, f => f.Xor(0x48));
        yield return new("v6-bad-magic", V6, DamageClass.Checksum, f => f.SetU32(0, 0x33414449));
        yield return new("v6-bad-id0-magic", V6, DamageClass.Checksum, f => f.Xor(f.GetSectionStart(SectionKind.Id0) + 0x1B, mask: 0x01));
        yield return new("v6c-bad-id0-magic", V6, DamageClass.Checksum, f => f.FixChecksums(f.Xor(f.GetSectionStart(SectionKind.Id0) + 0x1B, mask: 0x01)));
        yield return new("v6c-bad-til-magic", V6, DamageClass.Checksum, f => f.FixChecksums(f.Xor(f.GetSectionStart(SectionKind.Til), mask: 0x01)));
    }

    private static IEnumerable<CorruptFixture> GetSizeFields()
    {
        yield return new("u-size-id0-small", U, DamageClass.SizeFields, f => f.SetU64(f.GetLengthField(SectionKind.Id0), f.GetU64(f.GetLengthField(SectionKind.Id0)) - (ulong)f.PageSize));
        yield return new("u-size-id0-large", U, DamageClass.SizeFields, f => f.SetU64(f.GetLengthField(SectionKind.Id0), f.GetU64(f.GetLengthField(SectionKind.Id0)) + (ulong)f.PageSize));
        yield return new("u-size-id2-past-end", U, DamageClass.SizeFields, f => f.SetU64(f.GetLengthField(SectionKind.Id2), 0x100000));
        yield return new("u-stream-offset", U, DamageClass.SizeFields, f => f.SetU64(0x0E, f.GetU64(0x0E) + 1));
        yield return new("v6-len-id0-small", V6, DamageClass.SizeFields, f => f.SetU64(f.GetLengthField(SectionKind.Id0), f.GetU64(f.GetLengthField(SectionKind.Id0)) - 0x100));
        yield return new("v6-len-id0-large", V6, DamageClass.SizeFields, f => f.SetU64(f.GetLengthField(SectionKind.Id0), f.GetU64(f.GetLengthField(SectionKind.Id0)) + 0x100));
        yield return new("v6-off-til-past-end", V6, DamageClass.SizeFields, f => f.SetU64(FixtureBytes.GetOffsetField(SectionKind.Til), (ulong)f.Bytes.Length + 0x100));
        yield return new("v6-off-overlap", V6, DamageClass.SizeFields, f => f.SetU64(FixtureBytes.GetOffsetField(SectionKind.Id1), f.GetU64(FixtureBytes.GetOffsetField(SectionKind.Id0)) + 0x1000));
        yield return new("v6z-len-id1-small", V6Z, DamageClass.SizeFields, f => f.SetU64(f.GetLengthField(SectionKind.Id1), f.GetU64(f.GetLengthField(SectionKind.Id1)) - 0x40));
    }

    // Page 1 is the root (an index page), pages 2 and 3 are leaves (tiny-u and tiny-v6).
    private static IEnumerable<(string Name, Func<FixtureBytes, byte[]> Apply)> GetTreeEdits()
    {
        yield return ("leaf-type", f => f.SetU32(f.GetPageOffset(2), 7));
        yield return ("free-pointer", f => f.SetU32(f.GetPageOffset(0), 0x7FFF));
        yield return ("child-outside", f => f.SetU32(f.GetPageOffset(1, 6), 0x10000));
        yield return ("indent-past-key", f => f.SetU16(f.GetPageOffset(2, 6 + 6), 0x300));
        yield return ("record-past-page", f => f.SetU16(f.GetRecordOffset(2, 3), 0xFFF0));
        yield return ("entry-count", f => f.SetU16(f.GetPageOffset(3, 4), 0x7FFF));
        yield return ("root-outside", f => f.SetU32(f.GetPageOffset(0, 6), 0x1000));
        yield return ("page-zeroed", f => f.Patch(b => Array.Clear(b, checked((int)f.GetPageOffset(3)), f.PageSize)));
        yield return ("header-zeroed", f => f.Patch(b => Array.Clear(b, checked((int)f.GetPageOffset(0)), f.PageSize)));
        yield return ("root-zeroed", f => f.Patch(b => Array.Clear(b, checked((int)f.GetPageOffset(1)), f.PageSize)));
    }

    private static IEnumerable<CorruptFixture> GetTreeDamage()
    {
        foreach (var (name, apply) in GetTreeEdits())
        {
            yield return new("uc-id0-" + name, U, DamageClass.Id0Tree, f => f.FixChecksums(apply(f)));
            yield return new("v6-id0-" + name, V6, DamageClass.Id0Tree, apply);
        }
    }

    private static IEnumerable<(string Name, Func<FixtureBytes, byte[]> Apply)> GetId2Edits()
    {
        yield return ("range-count", f => f.SetU32(f.GetSectionStart(SectionKind.Id2) + 9, 0x7FFFFFFF));
        yield return ("range-garbage", f => f.Xor(f.GetSectionStart(SectionKind.Id2) + 13, 16));
        yield return ("no-terminator", f => f.Patch(b => Array.Clear(b, checked((int)(f.GetSectionStart(SectionKind.Id2) + f.GetSectionLength(SectionKind.Id2) - 8)), 8)));
        yield return ("entry-garbage", f => f.Xor(f.GetSectionMiddle(SectionKind.Id2), 8));
    }

    private static IEnumerable<CorruptFixture> GetId2Damage()
    {
        foreach (var (name, apply) in GetId2Edits())
        {
            yield return new("uc-id2-" + name, U, DamageClass.Id2, f => f.FixChecksums(apply(f)));
            yield return new("v6-id2-" + name, V6, DamageClass.Id2, apply);
        }
    }

    private static IEnumerable<(string Name, Func<FixtureBytes, byte[]> Apply)> GetNamEdits()
    {
        // VA* NAM header: u32 magic, 3, non-empty, 0x800, then word page count, word 0, word count.
        yield return ("page-count", f => f.SetU64(f.GetSectionStart(SectionKind.Nam) + 16, 1000));
        yield return ("count", f => f.SetU64(f.GetSectionStart(SectionKind.Nam) + 32, 0x100000));
        yield return ("unsorted", f => f.SetU64(f.GetSectionStart(SectionKind.Nam) + f.PageSize + 16, ulong.MaxValue - 15));
        yield return ("magic", f => f.Xor(f.GetSectionStart(SectionKind.Nam), 4));
    }

    private static IEnumerable<CorruptFixture> GetNamDamage()
    {
        foreach (var (name, apply) in GetNamEdits())
        {
            yield return new("uc-nam-" + name, U, DamageClass.Nam, f => f.FixChecksums(apply(f)));
            yield return new("v6-nam-" + name, V6, DamageClass.Nam, apply);
        }
    }

    private static IEnumerable<(string Name, Func<FixtureBytes, byte[]> Apply)> GetTilEdits()
    {
        yield return ("type-length", f => f.SetU32(f.GetTilBuckets().Types + 4, 0x7FFFFFF0));
        yield return ("type-count", f => f.SetU32(f.GetTilBuckets().Types, 1000));
        yield return ("type-string", f => f.Xor(f.GetTilBuckets().Types + 8 + 24, 8));
        yield return ("macro-bucket", f => f.SetU32(f.GetTilBuckets().Macros + 4, 0x100));
        yield return ("format", f => f.SetU32(f.GetSectionStart(SectionKind.Til) + 6, 0x99));
    }

    private static IEnumerable<CorruptFixture> GetTilDamage()
    {
        foreach (var (name, apply) in GetTilEdits())
        {
            yield return new("uc-til-" + name, U, DamageClass.Til, f => f.FixChecksums(apply(f)));
            yield return new("v6-til-" + name, V6, DamageClass.Til, apply);
        }
    }

    private static IEnumerable<CorruptFixture> GetCrossSection()
    {
        // The last named address moves past every segment; NAM stays sorted.
        yield return new("uc-x-nam-orphan", U, DamageClass.CrossSection, f =>
        {
            long nam = f.GetSectionStart(SectionKind.Nam);
            long count = (long)f.GetU64(nam + 32) / 2;
            return f.FixChecksums(f.SetU64(nam + f.PageSize + (count - 1) * 8, 0x7FFF0000));
        });
        yield return new("uc-x-func-no-chunk", U, DamageClass.CrossSection, f => f.FixChecksums(DeleteFunctionRecord(f)));
        yield return new("uc-x-id1-past-max", U, DamageClass.CrossSection, f =>
        {
            // VA* ID1 header: the end of the last range moves up by one page of addresses.
            long id1 = f.GetSectionStart(SectionKind.Id1);
            long last = id1 + 0x14 + (f.GetU32(id1 + 8) - 1) * 16 + 8;
            return f.FixChecksums(f.SetU64(last, f.GetU64(last) + 0x400));
        });
    }

    // Deletes the first `N$ funcs` supval and rewrites the database, so a function start in ID1 has no record.
    private static byte[] DeleteFunctionRecord(FixtureBytes f)
    {
        using var idb = IdbFile.Open(GetBasePath(U));
        if (!idb.Netnodes.TryGetNodeId("$ funcs", out ulong node))
            throw new InvalidDataException("no $ funcs node");
        byte[] prefix = new byte[10];
        prefix[0] = (byte)'.';
        BinaryPrimitives.WriteUInt64BigEndian(prefix.AsSpan(1), node);
        prefix[9] = (byte)'S';
        byte[] key;
        using (var records = idb.Id0.EnumeratePrefix(prefix))
        {
            if (!records.MoveNext())
                throw new InvalidDataException("no $ funcs supval");
            key = records.Current.Key.ToArray();
        }
        idb.Id0.GetOrCreateOverlay().Delete(key);
        using var output = new MemoryStream();
        IdbWriter.Write(idb, output);
        return output.ToArray();
    }

    private static IEnumerable<CorruptFixture> GetCompression()
    {
        yield return new("z-flip-mid", Z, DamageClass.Compression, f => f.Xor(f.Bytes.Length / 2, 16));
        yield return new("z-flip-end", Z, DamageClass.Compression, f => f.Xor(f.Bytes.Length - 64, 8));
        yield return new("z-size-small", Z, DamageClass.Compression, f => f.SetU64(f.GetLengthField(SectionKind.Id0), f.GetU64(f.GetLengthField(SectionKind.Id0)) - (ulong)f.PageSize));
        yield return new("z-size-large", Z, DamageClass.Compression, f => f.SetU64(f.GetLengthField(SectionKind.Id0), f.GetU64(f.GetLengthField(SectionKind.Id0)) + (ulong)f.PageSize));
        yield return new("v6z-flip-id0", V6Z, DamageClass.Compression, f => f.Xor(f.GetSectionMiddle(SectionKind.Id0), 16));
        yield return new("v6z-flip-til", V6Z, DamageClass.Compression, f => f.Xor(f.GetSectionMiddle(SectionKind.Til), 4));
        yield return new("v6z-size-id1", V6Z, DamageClass.Compression, f => f.SetU64(f.GetLengthField(SectionKind.Id1), f.GetU64(f.GetLengthField(SectionKind.Id1)) + 0x40));
    }
}
