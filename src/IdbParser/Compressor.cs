using System.Buffers;
using System.IO.Compression;
using System.IO.Hashing;

namespace IdbParser;

internal interface IStreamEncoder : IDisposable
{
    OperationStatus Compress(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed, out int written, bool isFinalBlock);
    void Reset();
}

internal sealed class ZLibStreamEncoder(ZLibEncoder encoder) : IStreamEncoder
{
    public OperationStatus Compress(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed, out int written, bool isFinalBlock) =>
        encoder.Compress(source, destination, out consumed, out written, isFinalBlock);

    public void Reset() => encoder.Reset();

    public void Dispose() => encoder.Dispose();
}

internal sealed class ZstdStreamEncoder(ZstandardEncoder encoder) : IStreamEncoder
{
    public OperationStatus Compress(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed, out int written, bool isFinalBlock) =>
        encoder.Compress(source, destination, out consumed, out written, isFinalBlock);

    public void Reset() => encoder.Reset();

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
/// Compresses what is written to it into <c>output</c> in chunks. With a frame size, a new
/// compressed frame starts after every that many input bytes.
/// </summary>
internal sealed class CompressingWriter : IBufferWriter<byte>, IDisposable
{
    private const int ChunkSize = 1 << 17;
    private const int OutputChunk = 1 << 16;

    private readonly IStreamEncoder encoder;
    private readonly IBufferWriter<byte> output;
    private readonly long frameSize;
    private byte[] buffer = ArrayPool<byte>.Shared.Rent(ChunkSize);
    private int used;
    private long frameUsed;

    public CompressingWriter(IStreamEncoder encoder, IBufferWriter<byte> output, long frameSize = 0)
    {
        this.encoder = encoder;
        this.output = output;
        this.frameSize = frameSize;
    }

    public CompressingWriter(ZLibEncoder encoder, IBufferWriter<byte> output)
        : this(new ZLibStreamEncoder(encoder), output)
    {
    }

    /// <summary>Uncompressed bytes written so far.</summary>
    public long Written { get; private set; }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        if (buffer.Length - used < Math.Max(sizeHint, 1))
        {
            CompressPending();
            if (sizeHint > buffer.Length)
            {
                ArrayPool<byte>.Shared.Return(buffer);
                buffer = ArrayPool<byte>.Shared.Rent(sizeHint);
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
    }

    /// <summary>Compresses the rest and ends the last frame.</summary>
    public void Finish()
    {
        CompressPending();
        if (frameUsed > 0 || Written == 0)
            Run([], isFinalBlock: true);
    }

    public void Dispose()
    {
        encoder.Dispose();
        if (buffer.Length > 0)
            ArrayPool<byte>.Shared.Return(buffer);
        buffer = [];
    }

    private void CompressPending()
    {
        var pending = buffer.AsSpan(0, used);
        while (!pending.IsEmpty)
        {
            int n = pending.Length;
            if (frameSize > 0)
                n = (int)Math.Min(n, frameSize - frameUsed);
            Run(pending[..n], isFinalBlock: false);
            frameUsed += n;
            pending = pending[n..];
            if (frameSize > 0 && frameUsed == frameSize)
            {
                Run([], isFinalBlock: true);
                encoder.Reset();
                frameUsed = 0;
            }
        }
        used = 0;
    }

    private void Run(ReadOnlySpan<byte> source, bool isFinalBlock)
    {
        while (true)
        {
            var destination = output.GetSpan(OutputChunk);
            var status = encoder.Compress(source, destination, out int consumed, out int written, isFinalBlock);
            output.Advance(written);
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
