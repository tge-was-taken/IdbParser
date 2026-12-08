using System.Text;
using IdbParser.Netnodes;
using IdbParser.Til;

namespace IdbParser.Database;

/// <summary>Database-wide values from the root node and its idainfo record (spec: Root Node).</summary>
public sealed class DatabaseInfo
{
    private const ulong InfoIndex = 0x41B994;
    private const ulong FileFormatIndex = 1;
    private const ulong Md5Index = 1302;
    private const ulong IdaVersionIndex = 1303;
    private const ulong Sha256Index = 1349;
    private const ulong DatabaseVersionIndex = unchecked((ulong)-1);
    private const ulong CreationTimeIndex = unchecked((ulong)-2);
    private const ulong InputCrc32Index = unchecked((ulong)-5);
    private const ulong ImageBaseIndex = unchecked((ulong)-6);
    private const ulong InputSizeIndex = unchecked((ulong)-8);

    // idainfo lflags bits.
    private const uint LflagPcFlat = 0x2;
    private const uint Lflag64Bit = 0x4;
    private const uint LflagBigEndian = 0x20;

    // '$ upgrade 700' A 0 bit: packed idainfo layout.
    private const ulong PackedInfoBit = 0x40;

    private DatabaseInfo()
    {
    }

    public ulong RootNodeId { get; private init; }

    /// <summary>Input file path as recorded when the database was created (Root Node V).</summary>
    public string? InputPath { get; private init; }

    public string? FileFormatName { get; private init; }
    public ulong? ImageBase { get; private init; }
    public ulong? InputFileSize { get; private init; }
    public uint? InputCrc32 { get; private init; }
    public byte[]? InputMd5 { get; private init; }
    public byte[]? InputSha256 { get; private init; }

    /// <summary>Version string of the IDA that last saved the database ("9.3"); absent before IDA 7.</summary>
    public string? IdaVersion { get; private init; }

    /// <summary>Database format version at creation (Root Node A -1).</summary>
    public ulong? DatabaseVersion { get; private init; }

    /// <summary>Creation time, Unix seconds (Root Node A -2).</summary>
    public ulong? CreationTime { get; private init; }

    /// <summary>Version field of the idainfo record.</summary>
    public ushort InfoVersion { get; private init; }

    /// <summary>
    /// Encoding of comment text (spec: Names and comments, text encoding): UTF-8 from idainfo version 700, the OEM
    /// code page before that (CP437 assumed).
    /// </summary>
    public Encoding TextEncoding => InfoVersion >= 700 ? Encoding.UTF8 : LegacyEncoding;

    private static Encoding LegacyEncoding => field ??= CodePagesEncodingProvider.Instance.GetEncoding(437)!;

    /// <summary>Processor module name, e.g. "metapc".</summary>
    public string Processor { get; private init; } = "";

    /// <summary>idainfo lflags; null for the fixed-layout idainfo of databases before IDA 7.</summary>
    public uint? Lflags { get; private init; }

    /// <summary>16, 32 or 64. From lflags, or from the widest segment when lflags is absent.</summary>
    public int AppBitness { get; private init; }

    public bool IsBigEndian => Lflags is uint flags && (flags & LflagBigEndian) != 0;

    public ulong? MinEa { get; private init; }
    public ulong? MaxEa { get; private init; }
    public ulong? StartEa { get; private init; }
    public ulong? MainEa { get; private init; }

    /// <summary>Added to an address to get its netnode id; 0 in almost every database.</summary>
    public ulong NetDelta { get; private init; }

    /// <summary>Compiler and type sizes of the database (idainfo cc); null before the packed layout.</summary>
    public CompilerInfo? Compiler { get; private init; }

    /// <summary>Every field of the packed idainfo record; null for older layouts.</summary>
    public IdaInfo? Packed { get; private init; }

    internal static DatabaseInfo Read(NetnodeStore store, SegmentTable segments)
    {
        if (!store.TryGetRootNodeId(out ulong rootId))
            throw new InvalidDataException("database has no Root Node");
        var root = store.GetNode(rootId);
        var info = root.TryGetSupval(InfoIndex, out var record) ? record : default;
        var parsed = ParseInfo(info, store);

        int bitness = parsed.Lflags is uint lf
            ? (lf & Lflag64Bit) != 0 ? 64 : (lf & LflagPcFlat) != 0 ? 32 : 16
            : segments.GetMaxBitness();

        return new DatabaseInfo
        {
            RootNodeId = rootId,
            InputPath = root.TryGetValue(out var path) ? GetText(path) : null,
            FileFormatName = root.GetSupString(FileFormatIndex),
            ImageBase = GetAlt(root, ImageBaseIndex),
            InputFileSize = GetAlt(root, InputSizeIndex),
            InputCrc32 = GetAlt(root, InputCrc32Index) is ulong crc ? (uint)crc : null,
            InputMd5 = root.TryGetSupval(Md5Index, out var md5) ? md5.ToArray() : null,
            InputSha256 = root.TryGetSupval(Sha256Index, out var sha) ? sha.ToArray() : null,
            IdaVersion = root.GetSupString(IdaVersionIndex),
            DatabaseVersion = GetAlt(root, DatabaseVersionIndex),
            CreationTime = GetAlt(root, CreationTimeIndex),
            InfoVersion = parsed.Version,
            Processor = parsed.Processor,
            Lflags = parsed.Lflags,
            AppBitness = bitness,
            MinEa = parsed.MinEa,
            MaxEa = parsed.MaxEa,
            StartEa = parsed.StartEa,
            MainEa = parsed.MainEa,
            NetDelta = parsed.NetDelta,
            Compiler = parsed.Compiler,
            Packed = parsed.Packed,
        };
    }

    private static ulong? GetAlt(Netnode node, ulong index) => node.TryGetAltval(index, out ulong value) ? value : null;

    private static string GetText(ReadOnlySpan<byte> bytes)
    {
        int end = bytes.IndexOf((byte)0);
        return Encoding.UTF8.GetString(end >= 0 ? bytes[..end] : bytes);
    }

    private record struct ParsedInfo(ushort Version, string Processor, uint? Lflags, ulong? MinEa, ulong? MaxEa, ulong? StartEa, ulong? MainEa, ulong NetDelta, CompilerInfo? Compiler = null, IdaInfo? Packed = null);

    // Three layouts: "ida\0" + u16 version + 8-byte processor (oldest), "IDA" + u16 version +
    // fixed fields (before 7.0), and "IDA" + u16 version + packed fields (7.0 and later, marked
    // by bit 0x40 of '$ upgrade 700' A 0). Only the packed layout is read past the processor name.
    private static ParsedInfo ParseInfo(ReadOnlySpan<byte> data, NetnodeStore store)
    {
        if (data.Length < 5)
            return default;
        bool oldMagic = data[..3].SequenceEqual("ida"u8);
        int offset = oldMagic ? 4 : 3;
        if (!oldMagic && !data[..3].SequenceEqual("IDA"u8))
            return default;
        ushort version = (ushort)(data[offset] | data[offset + 1] << 8);
        var rest = data[(offset + 2)..];
        if (oldMagic || !IsPackedLayout(store))
            return new ParsedInfo(version, GetText(rest[..Math.Min(16, rest.Length)]), null, null, null, null, null, 0);

        try
        {
            return ParsePacked(version, data, store);
        }
        catch (InvalidDataException)
        {
            return new ParsedInfo(version, "", null, null, null, null, null, 0);
        }
    }

    /// <summary>
    /// Widens min_ea and max_ea of the packed idainfo to cover [start, end), as IDA does when a
    /// segment is added or grows (spec: Segment edits).
    /// </summary>
    internal static void IncludeRange(NetnodeStore store, ulong start, ulong end)
    {
        if (!store.TryGetRootNodeId(out ulong rootId) || !IsPackedLayout(store))
            throw new NotSupportedException("the database has no packed idainfo record");
        var root = store.GetNode(rootId);
        if (!root.TryGetSupval(InfoIndex, out var record))
            throw new NotSupportedException("the database has no packed idainfo record");
        var info = IdaInfo.Parse(record, store.WordSize, GetUpgradeFlags(store));
        var buffer = new byte[RecordWriter.GetMaxIdaInfoLength(info, store.WordSize)];
        if (!buffer.AsSpan(0, RecordWriter.WriteIdaInfo(info, store.WordSize, buffer)).SequenceEqual(record))
            throw new NotSupportedException("the idainfo record does not re-encode to its stored bytes");
        if (start >= info.MinEa && end <= info.MaxEa)
            return;
        info.IncludeRange(start, end);
        root.SetSupval(InfoIndex, buffer.AsSpan(0, RecordWriter.WriteIdaInfo(info, store.WordSize, buffer)));
    }

    private static bool IsPackedLayout(NetnodeStore store) => (GetUpgradeFlags(store) & PackedInfoBit) != 0;

    private static ulong GetUpgradeFlags(NetnodeStore store) =>
        store.TryGetNode("$ upgrade 700", out var node) ? node.GetAltval(0) : 0;

    private static ParsedInfo ParsePacked(ushort version, ReadOnlySpan<byte> record, NetnodeStore store)
    {
        var info = IdaInfo.Parse(record, store.WordSize, GetUpgradeFlags(store));
        return new ParsedInfo(version, GetText(info.ProcessorName), info.Lflags, info.MinEa, info.MaxEa, info.StartEa, info.Main, info.NetDelta, info.Compiler, info);
    }
}

/// <summary>idainfo compiler record: id, cm byte (as in TIL headers) and type sizes in bytes (0 = unknown).</summary>
public readonly record struct CompilerInfo(
    CompilerId Id, bool Guessed, byte Cm, byte SizeInt, byte SizeBool, byte SizeEnum, byte DefaultAlign,
    byte SizeShort, byte SizeLong, byte SizeLongLong, byte SizeLongDouble);
