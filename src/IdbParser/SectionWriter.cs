using System.Buffers;

namespace IdbParser;

/// <summary>
/// Collects decompressed section bytes in native memory, moving them to a temporary file once
/// they exceed <see cref="IdbOpenOptions.InMemoryLimit"/>.
/// </summary>
internal sealed unsafe class SectionWriter : IDisposable
{
    private const int FileChunkSize = 1 << 20;
    private const long InitialCapacity = 1 << 20;

    private readonly SectionKind kind;
    private readonly IdbOpenOptions options;
    private NativeBuffer? buffer;
    private FileStream? file;
    private byte[]? chunk;
    private int chunkUsed;
    private long length;

    public SectionWriter(SectionKind kind, long expectedLength, IdbOpenOptions options)
    {
        this.kind = kind;
        this.options = options;
        if (expectedLength > options.InMemoryLimit)
            OpenFile();
        else
            buffer = new NativeBuffer(expectedLength >= 0 ? expectedLength : Math.Min(InitialCapacity, options.InMemoryLimit));
    }

    public long Length => length;

    public Span<byte> GetSpan()
    {
        if (file is null)
        {
            var b = buffer!;
            if (length == b.Capacity)
            {
                long next = b.Capacity * 2;
                if (next > options.InMemoryLimit)
                {
                    SpillToFile();
                    return chunk.AsSpan(chunkUsed);
                }
                b.Resize(next);
            }
            return new Span<byte>(b.Pointer + length, (int)Math.Min(b.Capacity - length, int.MaxValue));
        }
        return chunk.AsSpan(chunkUsed);
    }

    public void Advance(int count)
    {
        length += count;
        if (file is null)
            return;
        chunkUsed += count;
        if (chunkUsed == chunk!.Length)
            FlushChunk();
    }

    /// <summary>Finishes writing and returns the owner of the bytes (null when empty).</summary>
    public IDisposable? Complete(out byte* data)
    {
        data = null;
        if (length == 0)
            return null;

        if (file is null)
        {
            var b = buffer!;
            buffer = null;
            if (b.Capacity != length)
                b.Resize(length);
            data = b.Pointer;
            return b;
        }

        FlushChunk();
        ArrayPool<byte>.Shared.Return(chunk!);
        chunk = null;
        var f = file;
        file = null;
        var mapped = MappedFile.Open(f);
        data = mapped.Pointer;
        return mapped;
    }

    public void Dispose()
    {
        buffer?.Dispose();
        buffer = null;
        file?.Dispose();
        file = null;
        if (chunk is not null)
        {
            ArrayPool<byte>.Shared.Return(chunk);
            chunk = null;
        }
    }

    private void OpenFile()
    {
        string dir = options.TempDirectory ?? Path.GetTempPath();
        string path = Path.Combine(dir, $"idbparser-{Environment.ProcessId}-{Guid.NewGuid():N}.{kind}");
        var fileOptions = OperatingSystem.IsWindows() ? FileOptions.DeleteOnClose : FileOptions.None;
        file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1, fileOptions);
        // On Unix the open handle and the mapping keep the data alive after the name is gone.
        if (!OperatingSystem.IsWindows())
            File.Delete(path);
        chunk = ArrayPool<byte>.Shared.Rent(FileChunkSize);
        chunkUsed = 0;
    }

    private void SpillToFile()
    {
        OpenFile();
        var b = buffer!;
        long written = 0;
        while (written < length)
        {
            int n = (int)Math.Min(length - written, 1 << 30);
            RandomAccess.Write(file!.SafeFileHandle, new ReadOnlySpan<byte>(b.Pointer + written, n), written);
            written += n;
        }
        b.Dispose();
        buffer = null;
    }

    private void FlushChunk()
    {
        if (chunkUsed == 0)
            return;
        RandomAccess.Write(file!.SafeFileHandle, chunk.AsSpan(0, chunkUsed), length - chunkUsed);
        chunkUsed = 0;
    }
}
