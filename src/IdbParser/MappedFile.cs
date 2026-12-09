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
        // FileShare.Delete lets the file be deleted while mapped on Windows, as on Unix.
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.None);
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
    /// Drops the mapped pages from the resident set (working set on Windows). The data stays readable:
    /// the next access maps it again from the OS file cache.
    /// </summary>
    public void Release()
    {
        if (pointer is null)
            return;
        ReleaseCount++;
        long pageSize = Environment.SystemPageSize;
        long start = (long)pointer & -pageSize;
        long end = ((long)pointer + Length + pageSize - 1) & -pageSize;
        // VirtualUnlock on pages that are not locked removes them from the working set and fails with
        // ERROR_NOT_LOCKED, which is expected.
        if (OperatingSystem.IsWindows())
            _ = VirtualUnlock((void*)start, (nuint)(end - start));
        else
            _ = madvise((void*)start, (nuint)(end - start), MadviseDontNeed);
    }

    /// <summary>Bytes read after which <see cref="CountRead"/> releases the pages; 0 never.</summary>
    public long ReleaseInterval { get; set; }

    /// <summary>Times <see cref="Release"/> ran.</summary>
    public long ReleaseCount { get; private set; }

    /// <summary>
    /// Records <paramref name="bytes"/> newly brought into the resident set by a reader and releases
    /// the pages every <see cref="ReleaseInterval"/> bytes. Readers count from one budget per mapping.
    /// </summary>
    public void CountRead(long bytes)
    {
        if (ReleaseInterval <= 0)
            return;
        readSinceRelease += bytes;
        if (readSinceRelease < ReleaseInterval)
            return;
        readSinceRelease = 0;
        Release();
    }

    // MADV_DONTNEED is 4 on Linux and Darwin.
    [LibraryImport("libc")]
    private static partial int madvise(void* address, nuint length, int advice);

    [LibraryImport("kernel32")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool VirtualUnlock(void* address, nuint length);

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
