using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;

namespace IdbParser;

/// <summary>Read-only memory mapping of a whole file.</summary>
internal sealed unsafe partial class MappedFile : IDisposable
{
    private const int MadviseDontNeed = 4;

    private readonly MemoryMappedFile map;
    private readonly MemoryMappedViewAccessor view;
    private byte* pointer;
    private long readSinceRelease;

    private MappedFile(MemoryMappedFile map, MemoryMappedViewAccessor view, byte* pointer, long length)
    {
        this.map = map;
        this.view = view;
        this.pointer = pointer;
        Length = length;
    }

    public byte* Pointer => pointer;
    public long Length { get; }

    public static MappedFile Open(string path)
    {
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1, FileOptions.None);
        return Open(stream);
    }

    /// <summary>Maps <paramref name="stream"/>; takes ownership of it unless <paramref name="leaveOpen"/> is set.</summary>
    public static MappedFile Open(FileStream stream, bool leaveOpen = false)
    {
        long length = stream.Length;
        if (length == 0)
        {
            if (!leaveOpen)
                stream.Dispose();
            throw new InvalidDataException($"{stream.Name}: empty file");
        }

        MemoryMappedFile? map = null;
        MemoryMappedViewAccessor? view = null;
        try
        {
            map = MemoryMappedFile.CreateFromFile(stream, null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, leaveOpen);
            view = map.CreateViewAccessor(0, 0, MemoryMappedFileAccess.Read);
            byte* p = null;
            view.SafeMemoryMappedViewHandle.AcquirePointer(ref p);
            return new MappedFile(map, view, p + view.PointerOffset, length);
        }
        catch
        {
            view?.Dispose();
            if (map is null && !leaveOpen)
                stream.Dispose();
            map?.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Drops the mapped pages from the resident set. The data stays readable: the next access maps it
    /// again from the OS file cache. No effect on Windows.
    /// </summary>
    public void Release()
    {
        if (pointer is null || OperatingSystem.IsWindows())
            return;
        long pageSize = Environment.SystemPageSize;
        long start = (long)pointer & -pageSize;
        long end = ((long)pointer + Length + pageSize - 1) & -pageSize;
        _ = madvise((void*)start, (nuint)(end - start), MadviseDontNeed);
    }

    /// <summary>Bytes of sequential reads after which <see cref="CountSequentialRead"/> releases the pages; 0 never.</summary>
    public long ReleaseInterval { get; set; }

    /// <summary>Records a sequential read of <paramref name="bytes"/> and releases the pages every <see cref="ReleaseInterval"/> bytes.</summary>
    public void CountSequentialRead(long bytes)
    {
        if (ReleaseInterval <= 0)
            return;
        readSinceRelease += bytes;
        if (readSinceRelease < ReleaseInterval)
            return;
        readSinceRelease = 0;
        Release();
    }

    [LibraryImport("libc")]
    private static partial int madvise(void* address, nuint length, int advice);

    public void Dispose()
    {
        if (pointer is null)
            return;
        pointer = null;
        view.SafeMemoryMappedViewHandle.ReleasePointer();
        view.Dispose();
        map.Dispose();
    }
}
