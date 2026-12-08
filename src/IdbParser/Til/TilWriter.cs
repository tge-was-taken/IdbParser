using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;

namespace IdbParser.Til;

/// <summary>
/// Writes a TIL (spec: TIL, Header and Body): header, symbols, ordinals and aliases, types, macros.
/// Unchanged zipped buckets are copied as stored; other buckets are written from their entries.
/// </summary>
public static class TilWriter
{
    private const int CopyChunk = 1 << 20;

    /// <summary>Writes <paramref name="til"/> from its header bytes and bucket entries.</summary>
    public static void WriteSection(TilFile til, IBufferWriter<byte> output)
    {
        foreach (double _ in GetSectionSteps(til, output))
        {
        }
    }

    /// <summary><see cref="WriteSection"/> in steps of at most about 1 MiB of output; yields the share of bucket bytes done.</summary>
    internal static IEnumerable<double> GetSectionSteps(TilFile til, IBufferWriter<byte> output)
    {
        bool zip = (til.Header.Flags & TilFlags.Zip) != 0;
        bool macros = (til.Header.Flags & TilFlags.Macros) != 0;
        double total = Math.Max(1, (double)til.Symbols.Size + til.Types.Size + (macros ? til.Macros.Size : 0));
        double before = 0;
        BufferWriting.WriteBytes(output, til.Header.RawBytes);
        foreach (double share in GetBucketSteps(til.Symbols, zip, output))
            yield return (before + share * til.Symbols.Size) / total;
        before += til.Symbols.Size;
        if ((til.Header.Flags & TilFlags.Ordinals) != 0)
            WriteOrdinals(til.Header.Flags, til.NextOrdinal, til.Aliases, output);
        foreach (double share in GetBucketSteps(til.Types, zip, output))
            yield return (before + share * til.Types.Size) / total;
        before += til.Types.Size;
        if (macros)
        {
            foreach (double share in GetBucketSteps(til.Macros, zip, output))
                yield return (before + share * til.Macros.Size) / total;
        }
        BufferWriting.WriteBytes(output, til.TrailingBytes);
        yield return 1;
    }

    // Same bytes as WriteBucket(TilBucket, ...), with the stored or compressed bytes copied in chunks.
    private static IEnumerable<double> GetBucketSteps(TilBucket bucket, bool zip, IBufferWriter<byte> output)
    {
        if (!zip || bucket.IsCompressed || (bucket.Count == 0 && bucket.Size == 0))
        {
            bool copyCompressed = zip && bucket.IsCompressed;
            WriteU32(output, (uint)bucket.Count);
            WriteU32(output, (uint)bucket.Size);
            if (zip && !copyCompressed)
                yield break;
            int length = copyCompressed ? bucket.CompressedBytes.Length : bucket.Bytes.Length;
            if (copyCompressed)
                WriteU32(output, (uint)length);
            else
                CheckSize(length, bucket.Size);
            for (int at = 0; at < length; at += CopyChunk)
            {
                int n = Math.Min(CopyChunk, length - at);
                BufferWriting.WriteBytes(output, (copyCompressed ? bucket.CompressedBytes : bucket.Bytes).Slice(at, n));
                yield return (double)(at + n) / length;
            }
            yield break;
        }
        var packed = new ArrayBufferWriter<byte>();
        WriteBucket(bucket, zip, packed);
        for (int at = 0; at < packed.WrittenCount; at += CopyChunk)
        {
            int n = Math.Min(CopyChunk, packed.WrittenCount - at);
            BufferWriting.WriteBytes(output, packed.WrittenSpan.Slice(at, n));
            yield return (double)(at + n) / packed.WrittenCount;
        }
    }

    /// <summary>Next ordinal, then the alias pairs and a 0xFFFFFFFF terminator when the TIL has aliases and ordinals are in use.</summary>
    public static void WriteOrdinals(TilFlags flags, uint nextOrdinal, ReadOnlySpan<(uint Source, uint Target)> aliases, IBufferWriter<byte> output)
    {
        WriteU32(output, nextOrdinal);
        if ((flags & TilFlags.Aliases) == 0 || nextOrdinal == 0)
            return;
        foreach (var (source, target) in aliases)
        {
            WriteU32(output, source);
            WriteU32(output, target);
        }
        WriteU32(output, uint.MaxValue);
    }

    /// <summary>
    /// Writes a bucket from its entries, or copies the stored zlib stream when it was compressed and
    /// <paramref name="zip"/> is set.
    /// </summary>
    public static void WriteBucket(TilBucket bucket, bool zip, IBufferWriter<byte> output)
    {
        if (zip && bucket.IsCompressed)
        {
            WriteU32(output, (uint)bucket.Count);
            WriteU32(output, (uint)bucket.Size);
            WriteU32(output, (uint)bucket.CompressedBytes.Length);
            BufferWriting.WriteBytes(output, bucket.CompressedBytes);
            return;
        }
        WriteBucket(bucket.Count, bucket.Size, zip, o => BufferWriting.WriteBytes(o, bucket.Bytes), output);
    }

    /// <summary>
    /// Writes a bucket header and the entries from <paramref name="writeEntries"/>, which must write
    /// exactly <paramref name="size"/> bytes. With <paramref name="zip"/> the entries are zlib-compressed.
    /// </summary>
    public static void WriteBucket(int count, int size, bool zip, Action<IBufferWriter<byte>> writeEntries, IBufferWriter<byte> output)
    {
        WriteU32(output, (uint)count);
        WriteU32(output, (uint)size);
        if (zip && count == 0 && size == 0)
            return;
        if (!zip)
        {
            var counter = new CountingWriter(output);
            writeEntries(counter);
            CheckSize(counter.Written, size);
            return;
        }
        var packed = new ArrayBufferWriter<byte>();
        long written;
        using (var compressor = new CompressingWriter(new ZLibEncoder(), packed))
        {
            writeEntries(compressor);
            compressor.Finish();
            written = compressor.Written;
        }
        CheckSize(written, size);
        WriteU32(output, (uint)packed.WrittenCount);
        BufferWriting.WriteBytes(output, packed.WrittenSpan);
    }

    private static void CheckSize(long written, int size)
    {
        if (written != size)
            throw new InvalidOperationException($"bucket entries are {written} bytes, header says {size}");
    }

    private static void WriteU32(IBufferWriter<byte> output, uint value)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(output.GetSpan(4), value);
        output.Advance(4);
    }
}
