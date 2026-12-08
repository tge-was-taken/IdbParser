using IdbParser.Til;

namespace IdbParser.Tests;

/// <summary>TIL entries and type strings decode with no bytes left over.</summary>
public class TilLosslessTests
{
    private static readonly string IdaTilFolder =
        Environment.GetEnvironmentVariable("IDBPARSER_IDA_TIL") ?? "/mnt/c/Program Files/IDA Professional 9.3/til";

    public static IEnumerable<string> AllSamples() => Samples.All();

    public static IEnumerable<string> StockTils() =>
        Directory.Exists(IdaTilFolder)
            ? Directory.EnumerateFiles(IdaTilFolder, "*.til", SearchOption.AllDirectories)
                .Select(path => Path.GetRelativePath(IdaTilFolder, path)).Order(StringComparer.Ordinal)
            : ["missing"];

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task DatabaseTilDecodesFully(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.LocalTypes is not TilFile til)
            return;
        await Assert.That(CheckTil(til)).IsNull();
    }

    [Test]
    [MethodDataSource(nameof(StockTils))]
    public async Task StockTilDecodesFully(string relativePath)
    {
        string path = Path.Combine(IdaTilFolder, relativePath);
        if (!File.Exists(path))
            Skip.Test($"{path} not found");
        using var til = TilFile.Open(path);
        await Assert.That(CheckTil(til)).IsNull();
    }

    [Test]
    public async Task ReadsEmptyUdtWithExtendedCount()
    {
        // dt 0x7FFE then de 0: an empty struct with a long SDACL (0x80, C++ object), not a reference.
        var header = TilHeader.Read([.. "IDATIL"u8, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x51, 4, 1, 4, 0]);
        var type = TypeDecoder.Decode(header, [0x0D, 0xFF, 0xFF, 0x40, 0xF1, 0x80, 0x01], [], [], out var consumed);
        await Assert.That(type is UdtType { Members.Length: 0 }).IsTrue();
        await Assert.That(type.Tah.Bits).IsEqualTo(UdtType.UdtCppObject);
        await Assert.That(consumed.TypeString).IsEqualTo(7);
        var e = TypeDecoder.Decode(header, [0x2D, 0xFF, 0xFF, 0x40, 0x83], [], [], out consumed);
        await Assert.That(e is EnumType { Members.Length: 0, Bte: 0x83 }).IsTrue();
        await Assert.That(consumed.TypeString).IsEqualTo(5);
    }

    [Test]
    public async Task EntryEnumerationAllocatesNothing()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var til = idb.LocalTypes!;
        SumRaw(til.Types);
        long before = GC.GetAllocatedBytesForCurrentThread();
        long sum = SumRaw(til.Types);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        await Assert.That(sum).IsEqualTo((long)til.Types.Size);
        await Assert.That(allocated).IsEqualTo(0L);
    }

    private static long SumRaw(TilBucket bucket)
    {
        long sum = 0;
        foreach (var entry in bucket)
            sum += entry.Raw.Length;
        return sum;
    }

    // First problem found, or null.
    private static string? CheckTil(TilFile til)
    {
        if (!til.TrailingBytes.IsEmpty)
            return $"{til.TrailingBytes.Length} trailing bytes";
        if (til.Header.RawBytes.Length != til.Header.Length)
            return "header raw bytes";
        foreach (var bucket in new[] { til.Symbols, til.Types })
        {
            long raw = 0;
            for (int i = 0; i < bucket.Count; i++)
            {
                var entry = bucket[i];
                raw += entry.Raw.Length;
                if (entry.IsOpaque)
                    continue;
                var type = til.Decode(entry, out var consumed);
                if (consumed != new DecodedLengths(entry.TypeString.Length, entry.FieldNames.Length, entry.FieldComments.Length)
                    || type.SourceOffset != 0 || type.SourceLength != entry.TypeString.Length)
                    return $"{entry.GetName()}: consumed {consumed}";
            }
            if (raw != bucket.Size)
                return $"entries cover {raw} of {bucket.Size} bucket bytes";
        }
        return null;
    }
}
