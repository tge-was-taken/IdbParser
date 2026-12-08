using System.Buffers;
using Microsoft.Win32.SafeHandles;

namespace IdbParser;

/// <summary>Buffered sequential writes to a file handle, plus positional writes behind the current position.</summary>
internal sealed class FileOutput(SafeFileHandle handle) : IBufferWriter<byte>, IDisposable
{
    private const int BufferSize = 1 << 20;

    private byte[] buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
    private int used;
    private long flushed;

    public long Position => flushed + used;

    public Span<byte> GetSpan(int sizeHint = 0) => GetMemory(sizeHint).Span;

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        if (buffer.Length - used < Math.Max(sizeHint, 1))
        {
            Flush();
            if (sizeHint > buffer.Length)
            {
                ArrayPool<byte>.Shared.Return(buffer);
                buffer = ArrayPool<byte>.Shared.Rent(sizeHint);
            }
        }
        return buffer.AsMemory(used);
    }

    public void Advance(int count) => used += count;

    public void Flush()
    {
        if (used == 0)
            return;
        RandomAccess.Write(handle, buffer.AsSpan(0, used), flushed);
        flushed += used;
        used = 0;
    }

    /// <summary>Overwrites bytes already written, for example a header written last.</summary>
    public void Overwrite(long offset, ReadOnlySpan<byte> bytes)
    {
        if (offset + bytes.Length > Position)
            throw new ArgumentOutOfRangeException(nameof(offset), "positional write past the written bytes");
        Flush();
        RandomAccess.Write(handle, bytes, offset);
    }

    public void Dispose()
    {
        if (buffer.Length > 0)
            ArrayPool<byte>.Shared.Return(buffer);
        buffer = [];
    }
}
