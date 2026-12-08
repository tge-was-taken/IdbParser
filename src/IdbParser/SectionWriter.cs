using System.Buffers;

namespace IdbParser;

/// <summary>
/// Collects decompressed section bytes in native memory, moving them to a temporary file once
/// they exceed <see cref="IdbOpenOptions.InMemoryLimit"/>. Writing does no file I/O: when
/// <see cref="NeedsFlush"/> is set the caller runs <see cref="Flush"/> or <see cref="FlushAsync"/>.
/// </summary>
internal sealed unsafe partial class SectionWriter : IDisposable
{
    private const int FileChunkSize = 1 << 20;
    private const long InitialCapacity = 1 << 20;

    private readonly SectionKind kind;
    private readonly IdbOpenOptions options;
    private readonly bool asynchronous;
    private NativeBuffer? buffer;
    private NativeBuffer? spilled;
    private long spilledLength;
    private FileStream? file;
    private byte[]? chunk;
    private int chunkUsed;
    private long length;

    public SectionWriter(SectionKind kind, long expectedLength, IdbOpenOptions options, bool asynchronous = false)
    {
        this.kind = kind;
        this.options = options;
        this.asynchronous = asynchronous;
        if (expectedLength > options.InMemoryLimit)
            OpenFile();
        else
            buffer = new NativeBuffer(expectedLength >= 0 ? expectedLength : Math.Min(InitialCapacity, options.InMemoryLimit));
    }

    public long Length => length;

    /// <summary>Set when buffered bytes must go to the file before more can be written.</summary>
    public bool NeedsFlush => file is not null && (spilled is not null || chunkUsed == chunk!.Length);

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
                    // The memory bytes go to the file on the next flush.
                    OpenFile();
                    spilled = b;
                    spilledLength = length;
                    buffer = null;
                    return chunk;
                }
                b.Resize(next);
            }
            return new Span<byte>(b.Pointer + length, (int)Math.Min(b.Capacity - length, int.MaxValue));
        }
        if (chunkUsed == chunk!.Length)
            Flush();
        return chunk.AsSpan(chunkUsed);
    }

    public void Advance(int count)
    {
        length += count;
        if (file is not null)
            chunkUsed += count;
    }

    public void Flush()
    {
        if (file is null)
            return;
        if (spilled is not null)
        {
            for (long written = 0; written < spilledLength;)
            {
                int n = (int)Math.Min(spilledLength - written, 1 << 30);
                RandomAccess.Write(file.SafeFileHandle, new ReadOnlySpan<byte>(spilled.Pointer + written, n), written);
                written += n;
            }
            spilled.Dispose();
            spilled = null;
        }
        if (chunkUsed == 0)
            return;
        RandomAccess.Write(file.SafeFileHandle, chunk.AsSpan(0, chunkUsed), length - chunkUsed);
        chunkUsed = 0;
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

        Flush();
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
        spilled?.Dispose();
        spilled = null;
        file?.Dispose();
        file = null;
        if (chunk is not null)
        {
            ArrayPool<byte>.Shared.Return(chunk);
            chunk = null;
        }
    }

    /// <summary>
    /// Creates a read-write temporary file that is gone once closed: unlinked at once on Unix, where
    /// the handle and any mapping keep the data alive, and delete-on-close on Windows.
    /// </summary>
    public static FileStream CreateTempFile(string? directory, string suffix, bool asynchronous)
    {
        string path = Path.Combine(directory ?? Path.GetTempPath(), $"idbparser-{Environment.ProcessId}-{Guid.NewGuid():N}.{suffix}");
        var fileOptions = (OperatingSystem.IsWindows() ? FileOptions.DeleteOnClose : FileOptions.None)
            | (asynchronous ? FileOptions.Asynchronous : FileOptions.None);
        var stream = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1, fileOptions);
        if (!OperatingSystem.IsWindows())
            File.Delete(path);
        return stream;
    }

    private void OpenFile()
    {
        file = CreateTempFile(options.TempDirectory, kind.ToString(), asynchronous);
        chunk = ArrayPool<byte>.Shared.Rent(FileChunkSize);
        chunkUsed = 0;
    }
}

/// <summary>Memory over part of a <see cref="NativeBuffer"/>, for async writes of native bytes.</summary>
internal sealed unsafe class NativeMemoryManager(NativeBuffer buffer, long offset, int length) : MemoryManager<byte>
{
    public override Span<byte> GetSpan() => new(buffer.Pointer + offset, length);

    public override MemoryHandle Pin(int elementIndex = 0) => new(buffer.Pointer + offset + elementIndex);

    public override void Unpin()
    {
    }

    protected override void Dispose(bool disposing)
    {
    }
}
