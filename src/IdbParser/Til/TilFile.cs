using System.Buffers;
using System.IO.Compression;
using System.Text;

namespace IdbParser.Til;

/// <summary>
/// Type library: a standalone .til file or the TIL section of a database (spec TIL). Buckets are
/// located on open; entries are indexed on first use and types decoded only when asked.
/// </summary>
public sealed unsafe class TilFile : IDisposable
{
    private readonly MappedFile? file;
    private readonly byte[]? pinnedBytes;
    private readonly List<TilFile> bases = [];
    private readonly (uint Source, uint Target)[] aliases;
    private TilType?[]? decoded;
    private TypeLayout.CachedLayout[]? layouts;
    private int pointerSize;
    private CompilerId compiler;
    private int longDoubleSize;
    private Dictionary<ulong, int>? byOrdinal;
    private readonly byte* data;
    private readonly int totalLength;

    private TilFile(byte* data, long length, MappedFile? file, byte[]? owner = null)
    {
        this.file = file;
        pinnedBytes = owner;
        this.data = data;
        if (length > int.MaxValue)
            throw new InvalidDataException("TIL larger than 2 GiB");
        totalLength = (int)length;
        var span = new ReadOnlySpan<byte>(data, totalLength);
        Header = TilHeader.Read(span);
        PointerSize = Header.PointerSize;
        Compiler = Header.Compiler;
        LongDoubleSize = Header.SizeLongDouble;
        int pos = Header.Length;
        bool wide = Header.Format >= 0x12;
        bool zip = (Header.Flags & TilFlags.Zip) != 0;

        Symbols = ReadBucket(data, span, ref pos, zip, wide, false);
        aliases = [];
        if ((Header.Flags & TilFlags.Ordinals) != 0)
        {
            NextOrdinal = TilHeader.ReadU32(span, ref pos);
            if ((Header.Flags & TilFlags.Aliases) != 0 && NextOrdinal != 0)
                aliases = ReadAliases(span, ref pos);
        }
        Types = ReadBucket(data, span, ref pos, zip, wide, false);
        Macros = (Header.Flags & TilFlags.Macros) != 0 ? ReadBucket(data, span, ref pos, zip, wide, true) : TilBucket.Empty;
        Length = pos;
    }

    public TilHeader Header { get; }
    public TilBucket Symbols { get; }
    public TilBucket Types { get; }
    public TilBucket Macros { get; }

    /// <summary>
    /// Near pointer size in bytes, also used by the bases. Starts from the header cm byte; IDA
    /// sizes pointers by the compiler settings of the database that loads the TIL, so callers set it from those.
    /// </summary>
    public int PointerSize
    {
        get => pointerSize;
        set
        {
            pointerSize = value;
            foreach (var baseTil in bases)
                baseTil.PointerSize = value;
        }
    }

    /// <summary>
    /// Compiler used for layout and printing, also by the bases. Starts from the header; like
    /// <see cref="PointerSize"/>, IDA takes it from the database that loads the TIL.
    /// </summary>
    public CompilerId Compiler
    {
        get => compiler;
        set
        {
            compiler = value;
            foreach (var baseTil in bases)
                baseTil.Compiler = value;
        }
    }

    /// <summary>
    /// Size of long double in bytes (0 when unknown), also used by the bases. Starts from the header;
    /// like <see cref="PointerSize"/>, IDA takes it from the database that loads the TIL.
    /// </summary>
    public int LongDoubleSize
    {
        get => longDoubleSize;
        set
        {
            longDoubleSize = value;
            foreach (var baseTil in bases)
                baseTil.LongDoubleSize = value;
        }
    }

    /// <summary>First unused ordinal, or 0 when the TIL has no ordinals.</summary>
    public uint NextOrdinal { get; }

    /// <summary>Set when the TIL lives in memory (a rebuilt local types section) instead of a mapping.</summary>
    internal bool IsInMemory => pinnedBytes is not null;

    /// <summary>Bytes used by the header and buckets.</summary>
    public int Length { get; }

    /// <summary>Bytes after the buckets (TIL_STM streams); empty in every sample.</summary>
    public ReadOnlySpan<byte> TrailingBytes => new(data + Length, totalLength - Length);

    /// <summary>Ordinal aliases: Source is another number for the type at Target.</summary>
    public ReadOnlySpan<(uint Source, uint Target)> Aliases => aliases;

    /// <summary>Base TILs added with <see cref="LoadBases"/>; searched for names not found here.</summary>
    public IReadOnlyList<TilFile> Bases => bases;

    public static TilFile Open(string path)
    {
        var mapped = MappedFile.Open(path);
        try
        {
            return new TilFile(mapped.Pointer, mapped.Length, mapped);
        }
        catch
        {
            mapped.Dispose();
            throw;
        }
    }

    /// <summary>Reads a TIL section; the section must outlive the result.</summary>
    public static TilFile Read(Section section) => new(section.Pointer, section.Length, null);

    /// <summary>Reads a TIL from a pinned array (GC.AllocateArray with pinned set), which the result keeps alive.</summary>
    internal static TilFile FromPinnedBytes(byte[] bytes)
    {
        byte* p = (byte*)System.Runtime.CompilerServices.Unsafe.AsPointer(ref System.Runtime.InteropServices.MemoryMarshal.GetArrayDataReference(bytes));
        return new TilFile(p, bytes.Length, null, bytes);
    }

    /// <summary>
    /// Opens each dependency named in the header from the first folder (or its subfolders) that has
    /// "name.til", recursively. Missing ones are skipped and returned.
    /// </summary>
    public List<string> LoadBases(IReadOnlyList<string> folders)
    {
        var missing = new List<string>();
        foreach (string name in Header.Dependencies)
        {
            string? path = FindTilFile(name, folders);
            if (path is null)
            {
                missing.Add(name);
                continue;
            }
            var baseTil = Open(path);
            baseTil.PointerSize = PointerSize;
            baseTil.Compiler = Compiler;
            if (LongDoubleSize != 0)
                baseTil.LongDoubleSize = LongDoubleSize;
            missing.AddRange(baseTil.LoadBases(folders));
            bases.Add(baseTil);
        }
        return missing;
    }

    /// <summary>
    /// Opens the TILs that <paramref name="til"/>'s header names as bases, with their own bases, from the
    /// first folder (or subfolder) that has "name.til". Throws when one is missing; the caller disposes them.
    /// </summary>
    public static List<TilFile> OpenBases(TilFile til, IReadOnlyList<string> folders)
    {
        var opened = new List<TilFile>();
        try
        {
            foreach (string name in til.Header.Dependencies)
            {
                string path = FindTilFile(name, folders) ?? throw new FileNotFoundException($"base TIL {name} not found in {string.Join(", ", folders)}");
                var baseTil = Open(path);
                opened.Add(baseTil);
                baseTil.PointerSize = til.PointerSize;
                baseTil.Compiler = til.Compiler;
                if (til.LongDoubleSize != 0)
                    baseTil.LongDoubleSize = til.LongDoubleSize;
                if (baseTil.LoadBases(folders) is [var missing, ..])
                    throw new FileNotFoundException($"base TIL {missing} not found in {string.Join(", ", folders)}");
            }
            return opened;
        }
        catch
        {
            foreach (var baseTil in opened)
                baseTil.Dispose();
            throw;
        }
    }

    private static string? FindTilFile(string name, IReadOnlyList<string> folders)
    {
        string fileName = name.EndsWith(".til", StringComparison.OrdinalIgnoreCase) ? name : name + ".til";
        foreach (string folder in folders)
        {
            if (!Directory.Exists(folder))
                continue;
            string direct = Path.Combine(folder, fileName);
            if (File.Exists(direct))
                return direct;
            foreach (string sub in Directory.EnumerateDirectories(folder))
            {
                string candidate = Path.Combine(sub, fileName);
                if (File.Exists(candidate))
                    return candidate;
            }
        }
        return null;
    }

    /// <summary>Index in <see cref="Types"/> of the type with this ordinal (aliases followed), or -1.</summary>
    public int IndexOfOrdinal(ulong ordinal)
    {
        foreach (var (source, target) in aliases)
        {
            if (source == ordinal)
            {
                ordinal = target;
                break;
            }
        }
        var map = byOrdinal;
        if (map is null)
        {
            map = new Dictionary<ulong, int>(Types.Count);
            for (int i = 0; i < Types.Count; i++)
                map.TryAdd(Types[i].Ordinal, i);
            byOrdinal = map;
        }
        return map.TryGetValue(ordinal, out int index) ? index : -1;
    }

    /// <summary>Decodes the type at <paramref name="index"/> in <see cref="Types"/>; cached.</summary>
    public TilType GetType(int index)
    {
        decoded ??= new TilType?[Types.Count];
        return decoded[index] ??= Decode(Types[index]);
    }

    /// <summary>The type at <paramref name="index"/>, decoded again unless <see cref="GetType"/> has cached it; the result is not cached.</summary>
    internal TilType PeekType(int index) => decoded?[index] ?? Decode(Types[index]);

    /// <summary>Size and alignment of the type at <paramref name="index"/>, computed once.</summary>
    internal ref TypeLayout.CachedLayout GetLayoutSlot(int index)
    {
        layouts ??= new TypeLayout.CachedLayout[Types.Count];
        return ref layouts[index];
    }

    /// <summary>Decodes an entry of this TIL (symbol or type).</summary>
    public TilType Decode(TilEntry entry) =>
        MarkN128(entry, TypeDecoder.Decode(Header, entry.TypeString, entry.FieldNames, entry.FieldComments));

    /// <summary>Decodes a serialized type (type string, field names, field comments) with this TIL's header.</summary>
    public TilType Decode(ReadOnlySpan<byte> type, ReadOnlySpan<byte> fieldNames, ReadOnlySpan<byte> fieldComments) =>
        TypeDecoder.Decode(Header, type, fieldNames, fieldComments);

    /// <summary>Decodes an entry and reports how many bytes of each part the decoder consumed.</summary>
    public TilType Decode(TilEntry entry, out DecodedLengths consumed) =>
        MarkN128(entry, TypeDecoder.Decode(Header, entry.TypeString, entry.FieldNames, entry.FieldComments, out consumed));

    private static TilType MarkN128(TilEntry entry, TilType type)
    {
        if (type is UdtType udt && entry.Name.SequenceEqual("__n128"u8))
            udt.IsNamedN128 = true;
        return type;
    }

    /// <summary>Finds a named type here, then in the bases.</summary>
    public bool TryFindType(ReadOnlySpan<byte> name, out TilFile owner, out int index)
    {
        index = Types.IndexOf(name);
        if (index >= 0)
        {
            owner = this;
            return true;
        }
        foreach (var baseTil in bases)
        {
            if (baseTil.TryFindType(name, out owner, out index))
                return true;
        }
        owner = this;
        return false;
    }

    public bool TryFindType(string name, out TilFile owner, out int index)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(name);
        return TryFindType(bytes, out owner, out index);
    }

    /// <summary>Resolves a reference made from a type in this TIL. Ordinals are local to this TIL.</summary>
    public bool TryResolve(ReferenceType reference, out TilFile owner, out int index)
    {
        if (reference.Name is null)
        {
            owner = this;
            index = IndexOfOrdinal(reference.Ordinal);
            return index >= 0;
        }
        return TryFindType(reference.Name, out owner, out index);
    }

    public void Dispose()
    {
        foreach (var baseTil in bases)
            baseTil.Dispose();
        file?.Dispose();
    }

    private static (uint, uint)[] ReadAliases(ReadOnlySpan<byte> span, ref int pos)
    {
        var list = new List<(uint, uint)>();
        while (true)
        {
            uint source = TilHeader.ReadU32(span, ref pos);
            if (source == uint.MaxValue)
                break;
            list.Add((source, TilHeader.ReadU32(span, ref pos)));
        }
        return [.. list];
    }

    private static TilBucket ReadBucket(byte* data, ReadOnlySpan<byte> span, ref int pos, bool zip, bool wide, bool isMacros)
    {
        int count = (int)TilHeader.ReadU32(span, ref pos);
        int size = (int)TilHeader.ReadU32(span, ref pos);
        if (!zip)
        {
            if (size > span.Length - pos)
                throw new InvalidDataException($"TIL bucket of 0x{size:X} bytes at 0x{pos:X} past the end");
            var bucket = new TilBucket(data + pos, size, count, wide, isMacros);
            pos += size;
            return bucket;
        }
        if (count == 0 && size == 0)
            return TilBucket.Empty;
        int packed = (int)TilHeader.ReadU32(span, ref pos);
        byte[] output = GC.AllocateUninitializedArray<byte>(size, pinned: true);
        using (var decoder = new ZLibDecoder())
        {
            var status = decoder.Decompress(span.Slice(pos, packed), output, out _, out int written);
            if (status != OperationStatus.Done || written != size)
                throw new InvalidDataException($"TIL bucket at 0x{pos:X}: zlib {status}, {written} of {size} bytes");
        }
        pos += packed;
        fixed (byte* p = output)
            return new TilBucket(p, size, count, wide, isMacros, output, data + pos - packed, packed);
    }
}
