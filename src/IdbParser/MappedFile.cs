using System.IO.MemoryMappedFiles;

namespace IdbParser;

/// <summary>Read-only memory mapping of a whole file.</summary>
internal sealed unsafe class MappedFile : IDisposable
{
    private readonly MemoryMappedFile map;
    private readonly MemoryMappedViewAccessor view;
    private byte* pointer;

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
