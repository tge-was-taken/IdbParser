using System.Buffers;
using System.IO.Compression;
using System.IO.Hashing;

namespace IdbParser;

internal interface IStreamEncoder : IDisposable
{
    OperationStatus Compress(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed, out int written, bool isFinalBlock);
}

internal sealed class ZLibStreamEncoder(ZLibEncoder encoder) : IStreamEncoder
{
    public OperationStatus Compress(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed, out int written, bool isFinalBlock) =>
        encoder.Compress(source, destination, out consumed, out written, isFinalBlock);

    public void Dispose() => encoder.Dispose();
}

internal sealed class ZstdStreamEncoder(ZstandardEncoder encoder) : IStreamEncoder
{
    public OperationStatus Compress(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed, out int written, bool isFinalBlock) =>
        encoder.Compress(source, destination, out consumed, out written, isFinalBlock);

    public void Dispose() => encoder.Dispose();
}

/// <summary>Counts the bytes advanced through to another writer and optionally adds them to a CRC32.</summary>
internal sealed class CountingWriter(IBufferWriter<byte> output, Crc32? crc = null) : IBufferWriter<byte>
{
    private Memory<byte> last;

    public long Written { get; private set; }

    public void Advance(int count)
    {
        crc?.Append(last.Span[..count]);
        output.Advance(count);
        Written += count;
    }

    public Memory<byte> GetMemory(int sizeHint = 0) => last = output.GetMemory(sizeHint);

    public Span<byte> GetSpan(int sizeHint = 0) => GetMemory(sizeHint).Span;
}

/// <summary>
/// Compresses what is written to it into <c>output</c> as one zlib stream or one zstd frame. The
/// encoder always gets fixed input chunks and a fixed output buffer, so the compressed bytes depend
/// only on the input, not on how callers or <c>output</c> size their spans.
/// </summary>
internal sealed class CompressingWriter : IBufferWriter<byte>, IDisposable
{
    private const int ChunkSize = 1 << 17;
    private const int OutputChunk = 1 << 16;

    private readonly IStreamEncoder encoder;
    private readonly IBufferWriter<byte> output;
    private byte[] buffer = ArrayPool<byte>.Shared.Rent(ChunkSize);
    private byte[] compressed = ArrayPool<byte>.Shared.Rent(OutputChunk);
    private int used;

    public CompressingWriter(IStreamEncoder encoder, IBufferWriter<byte> output)
    {
        this.encoder = encoder;
        this.output = output;
    }

    public CompressingWriter(ZLibEncoder encoder, IBufferWriter<byte> output)
        : this(new ZLibStreamEncoder(encoder), output)
    {
    }

    /// <summary>Uncompressed bytes written so far.</summary>
    public long Written { get; private set; }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        int needed = Math.Max(sizeHint, 1);
        if (buffer.Length - used < needed)
        {
            CompressFullChunks();
            if (buffer.Length - used < needed)
            {
                var larger = ArrayPool<byte>.Shared.Rent(used + needed);
                buffer.AsSpan(0, used).CopyTo(larger);
                ArrayPool<byte>.Shared.Return(buffer);
                buffer = larger;
            }
        }
        return buffer.AsSpan(used);
    }

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        GetSpan(sizeHint);
        return buffer.AsMemory(used);
    }

    public void Advance(int count)
    {
        used += count;
        Written += count;
        if (used >= ChunkSize)
            CompressFullChunks();
    }

    /// <summary>Compresses the rest and ends the stream.</summary>
    public void Finish()
    {
        CompressFullChunks();
        if (used > 0)
            Run(buffer.AsSpan(0, used), isFinalBlock: false);
        used = 0;
        Run([], isFinalBlock: true);
    }

    public void Dispose()
    {
        encoder.Dispose();
        if (buffer.Length > 0)
            ArrayPool<byte>.Shared.Return(buffer);
        if (compressed.Length > 0)
            ArrayPool<byte>.Shared.Return(compressed);
        buffer = [];
        compressed = [];
    }

    private void CompressFullChunks()
    {
        int start = 0;
        while (used - start >= ChunkSize)
        {
            Run(buffer.AsSpan(start, ChunkSize), isFinalBlock: false);
            start += ChunkSize;
        }
        if (start == 0)
            return;
        buffer.AsSpan(start, used - start).CopyTo(buffer);
        used -= start;
    }

    private void Run(ReadOnlySpan<byte> source, bool isFinalBlock)
    {
        var destination = compressed.AsSpan(0, OutputChunk);
        while (true)
        {
            var status = encoder.Compress(source, destination, out int consumed, out int written, isFinalBlock);
            output.Write(destination[..written]);
            source = source[consumed..];
            switch (status)
            {
                case OperationStatus.Done when source.IsEmpty:
                    return;
                case OperationStatus.InvalidData:
                    throw new InvalidOperationException("compressor rejected its input");
            }
        }
    }
}
