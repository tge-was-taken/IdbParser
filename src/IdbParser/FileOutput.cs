using System.Buffers;
using Microsoft.Win32.SafeHandles;

namespace IdbParser;

/// <summary>
/// Collects sequential writes in memory until <see cref="Flush"/> or <see cref="FlushAsync"/>, which
/// write them to a file handle or a seekable stream. Writing never does I/O, so one producer serves
/// sync and async callers. <see cref="Overwrite"/> patches bytes already written.
/// </summary>
internal sealed class FileOutput : IBufferWriter<byte>, IDisposable
{
    public const int ChunkSize = 1 << 20;

    private readonly SafeFileHandle? handle;
    private readonly Stream? stream;
    private readonly long streamStart;
    private readonly List<Memory<byte>> full = [];
    private readonly List<byte[]> rented = [];
    private readonly List<(long Offset, byte[] Bytes)> patches = [];
    private byte[] buffer = [];
    private int used;
    private long pendingFull;
    private long flushed;

    public FileOutput(SafeFileHandle handle) => this.handle = handle;

    /// <summary>Writes to <paramref name="stream"/> from its current position; it must be seekable.</summary>
    public FileOutput(Stream stream)
    {
        this.stream = stream;
        streamStart = stream.Position;
    }

    public long Position => flushed + pendingFull + used;

    /// <summary>Bytes written and not yet flushed.</summary>
    public long Pending => pendingFull + used;

    public Span<byte> GetSpan(int sizeHint = 0) => GetMemory(sizeHint).Span;

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        if (buffer.Length - used < Math.Max(sizeHint, 1))
        {
            if (used > 0)
            {
                full.Add(buffer.AsMemory(0, used));
                pendingFull += used;
            }
            buffer = ArrayPool<byte>.Shared.Rent(Math.Max(sizeHint, ChunkSize));
            rented.Add(buffer);
            used = 0;
        }
        return buffer.AsMemory(used);
    }

    public void Advance(int count) => used += count;

    /// <summary>Overwrites bytes already written, for example a header written last.</summary>
    public void Overwrite(long offset, ReadOnlySpan<byte> bytes)
    {
        if (offset < 0 || offset + bytes.Length > Position)
            throw new ArgumentOutOfRangeException(nameof(offset), "positional write past the written bytes");
        if (offset < flushed)
        {
            int n = (int)Math.Min(bytes.Length, flushed - offset);
            patches.Add((offset, bytes[..n].ToArray()));
            bytes = bytes[n..];
            offset += n;
        }
        long at = flushed;
        foreach (var chunk in PendingChunks())
        {
            if (bytes.IsEmpty)
                break;
            if (offset < at + chunk.Length)
            {
                int start = (int)(offset - at);
                int n = Math.Min(bytes.Length, chunk.Length - start);
                bytes[..n].CopyTo(chunk.Span[start..]);
                bytes = bytes[n..];
                offset += n;
            }
            at += chunk.Length;
        }
    }

    public void Flush()
    {
        foreach (var chunk in PendingChunks())
        {
            if (handle is not null)
                RandomAccess.Write(handle, chunk.Span, flushed);
            else
            {
                stream!.Position = streamStart + flushed;
                stream.Write(chunk.Span);
            }
            flushed += chunk.Length;
        }
        foreach (var (offset, bytes) in patches)
        {
            if (handle is not null)
                RandomAccess.Write(handle, bytes, offset);
            else
            {
                stream!.Position = streamStart + offset;
                stream.Write(bytes);
            }
        }
        Clear();
    }

    public async ValueTask FlushAsync(CancellationToken cancellationToken)
    {
        foreach (var chunk in PendingChunks())
        {
            if (handle is not null)
                await RandomAccess.WriteAsync(handle, chunk, flushed, cancellationToken).ConfigureAwait(false);
            else
            {
                stream!.Position = streamStart + flushed;
                await stream.WriteAsync(chunk, cancellationToken).ConfigureAwait(false);
            }
            flushed += chunk.Length;
        }
        foreach (var (offset, bytes) in patches)
        {
            if (handle is not null)
                await RandomAccess.WriteAsync(handle, bytes, offset, cancellationToken).ConfigureAwait(false);
            else
            {
                stream!.Position = streamStart + offset;
                await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
            }
        }
        Clear();
    }

    public void Dispose()
    {
        foreach (var array in rented)
            ArrayPool<byte>.Shared.Return(array);
        rented.Clear();
        full.Clear();
        buffer = [];
        used = 0;
    }

    private IEnumerable<Memory<byte>> PendingChunks()
    {
        foreach (var chunk in full)
            yield return chunk;
        if (used > 0)
            yield return buffer.AsMemory(0, used);
    }

    // Keeps the newest buffer for further writes and returns the others to the pool.
    private void Clear()
    {
        foreach (var array in rented)
        {
            if (!ReferenceEquals(array, buffer))
                ArrayPool<byte>.Shared.Return(array);
        }
        rented.Clear();
        if (buffer.Length > 0)
            rented.Add(buffer);
        full.Clear();
        pendingFull = 0;
        used = 0;
        patches.Clear();
    }
}
