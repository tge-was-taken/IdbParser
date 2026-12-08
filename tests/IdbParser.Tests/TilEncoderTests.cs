using System.Buffers;
using IdbParser.Til;

namespace IdbParser.Tests;

/// <summary>Type strings and TIL sections re-encode to the stored bytes.</summary>
public class TilEncoderTests
{
    private static readonly string IdaTilFolder =
        Environment.GetEnvironmentVariable("IDBPARSER_IDA_TIL") ?? "/mnt/c/Program Files/IDA Professional 9.3/til";

    public static IEnumerable<string> AllSamples() => Samples.All();

    public static IEnumerable<string> StockTils() => TilLosslessTests.StockTils();

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task DatabaseTilReencodes(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.LocalTypes is not TilFile til)
            return;
        var stored = idb.GetSection(SectionKind.Til)!.AsSpan().ToArray();
        var copy = new ArrayBufferWriter<byte>();
        TilWriter.WriteSection(til, copy);
        await Assert.That(copy.WrittenSpan.SequenceEqual(stored)).IsTrue();

        var encoded = new ArrayBufferWriter<byte>();
        string? problem = WriteEncoded(til, encoded);
        await Assert.That(problem).IsNull();
        await Assert.That(encoded.WrittenSpan.SequenceEqual(stored)).IsTrue();
    }

    [Test]
    [MethodDataSource(nameof(StockTils))]
    public async Task StockTilReencodes(string relativePath)
    {
        string path = Path.Combine(IdaTilFolder, relativePath);
        if (!File.Exists(path))
            Skip.Test($"{path} not found");
        using var til = TilFile.Open(path);
        var stored = File.ReadAllBytes(path);
        var copy = new ArrayBufferWriter<byte>();
        TilWriter.WriteSection(til, copy);
        await Assert.That(copy.WrittenSpan.SequenceEqual(stored)).IsTrue();

        // Encoded buckets are recompressed when the TIL is zipped, so compare the entries after reading back.
        var encoded = new ArrayBufferWriter<byte>();
        await Assert.That(WriteEncoded(til, encoded)).IsNull();
        if ((til.Header.Flags & TilFlags.Zip) == 0)
        {
            await Assert.That(encoded.WrittenSpan.SequenceEqual(stored)).IsTrue();
            return;
        }
        string temp = Path.Combine(Path.GetTempPath(), $"idbparser-test-{Guid.NewGuid():N}.til");
        try
        {
            File.WriteAllBytes(temp, encoded.WrittenSpan);
            using var reread = TilFile.Open(temp);
            await Assert.That(reread.Length).IsEqualTo(encoded.WrittenCount);
            await Assert.That(reread.Symbols.Bytes.SequenceEqual(til.Symbols.Bytes)).IsTrue();
            await Assert.That(reread.Types.Bytes.SequenceEqual(til.Types.Bytes)).IsTrue();
            await Assert.That(reread.Macros.Bytes.SequenceEqual(til.Macros.Bytes)).IsTrue();
            await Assert.That(reread.NextOrdinal).IsEqualTo(til.NextOrdinal);
        }
        finally
        {
            File.Delete(temp);
        }
    }

    [Test]
    public async Task EncodesNewTypes()
    {
        var header = TilHeader.Read([.. "IDATIL"u8, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x51, 4, 1, 4, 0]);
        var pointer = new PointerType(new BasicType(TypeKind.Integer, 4) { Sign = IntegerSign.Unsigned });
        var udt = new UdtType(false, [new UdtMember("count", pointer), new UdtMember("name", new ReferenceType(ReferenceKind.Typedef, "LPCSTR", 0))]);
        var encoded = TypeEncoder.Encode(udt);
        await Assert.That(Convert.ToHexString(encoded.TypeString)).IsEqualTo("0D110A243D074C5043535452");
        var decoded = TypeDecoder.Decode(header, encoded.TypeString, encoded.FieldNames, encoded.FieldComments);
        await Assert.That(decoded is UdtType { Members: [{ Name: "count", Type: PointerType }, { Name: "name", Type: ReferenceType { Name: "LPCSTR" } }] }).IsTrue();

        var enumType = new EnumType([new EnumMember("A", 1), new EnumMember("B", 0x100)]);
        var e = TypeEncoder.Encode(enumType);
        await Assert.That(Convert.ToHexString(e.TypeString)).IsEqualTo("2D038041837F");
        var big = new IdbParser.Til.ArrayType(new BasicType(TypeKind.Integer, 1), 0x9000) { Base = 0 };
        await Assert.That(Convert.ToHexString(TypeEncoder.Encode(big).TypeString)).IsEqualTo("0B80808080808082A08002");
    }

    // Writes the TIL with every type string, field name and comment list encoded from the decoded type.
    private static string? WriteEncoded(TilFile til, IBufferWriter<byte> output)
    {
        bool zip = (til.Header.Flags & TilFlags.Zip) != 0;
        output.Write(til.Header.RawBytes);
        string? problem = WriteEncodedBucket(til, til.Symbols, zip, output);
        if ((til.Header.Flags & TilFlags.Ordinals) != 0)
            TilWriter.WriteOrdinals(til.Header.Flags, til.NextOrdinal, til.Aliases, output);
        problem ??= WriteEncodedBucket(til, til.Types, zip, output);
        if ((til.Header.Flags & TilFlags.Macros) != 0)
        {
            var macros = new ArrayBufferWriter<byte>();
            for (int i = 0; i < til.Macros.Count; i++)
                TilEntryWriter.WriteMacro(til.Macros.GetMacro(i), macros);
            TilWriter.WriteBucket(til.Macros.Count, macros.WrittenCount, zip, o => o.Write(macros.WrittenSpan), output);
        }
        return problem;
    }

    private static string? WriteEncodedBucket(TilFile til, TilBucket bucket, bool zip, IBufferWriter<byte> output)
    {
        var entries = new ArrayBufferWriter<byte>();
        string? problem = null;
        foreach (var entry in bucket)
        {
            if (entry.IsOpaque)
            {
                TilEntryWriter.WriteEntry(entry, bucket.HasWideOrdinals, entries);
                continue;
            }
            var encoded = TypeEncoder.Encode(til.Decode(entry));
            if (problem is null && !encoded.TypeString.AsSpan().SequenceEqual(entry.TypeString))
                problem = $"{entry.GetName()}: type {Convert.ToHexString(encoded.TypeString)}, stored {Convert.ToHexString(entry.TypeString)}";
            var d = entries.GetSpan(TilEntryWriter.GetEntryLength(entry.Flags, entry.Name, encoded.TypeString, entry.Comment,
                encoded.FieldNames, encoded.FieldComments, bucket.HasWideOrdinals));
            int n = TilEntryWriter.WriteEntry(entry.Flags, entry.Name, entry.Ordinal, encoded.TypeString, entry.Comment,
                encoded.FieldNames, encoded.FieldComments, entry.StorageClass, bucket.HasWideOrdinals, d);
            entries.Advance(n);
        }
        TilWriter.WriteBucket(bucket.Count, entries.WrittenCount, zip, o => o.Write(entries.WrittenSpan), output);
        return problem;
    }
}
