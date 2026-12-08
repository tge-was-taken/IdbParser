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
    /// <summary>Writes <paramref name="til"/> from its header bytes and bucket entries.</summary>
    public static void WriteSection(TilFile til, IBufferWriter<byte> output)
    {
        bool zip = (til.Header.Flags & TilFlags.Zip) != 0;
        BufferWriting.WriteBytes(output, til.Header.RawBytes);
        WriteBucket(til.Symbols, zip, output);
        if ((til.Header.Flags & TilFlags.Ordinals) != 0)
            WriteOrdinals(til.Header.Flags, til.NextOrdinal, til.Aliases, output);
        WriteBucket(til.Types, zip, output);
        if ((til.Header.Flags & TilFlags.Macros) != 0)
            WriteBucket(til.Macros, zip, output);
        BufferWriting.WriteBytes(output, til.TrailingBytes);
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
