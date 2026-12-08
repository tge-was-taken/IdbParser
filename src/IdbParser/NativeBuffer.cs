using System.Runtime.InteropServices;

namespace IdbParser;

/// <summary>Growable block of native memory, outside the GC heap.</summary>
internal sealed unsafe class NativeBuffer : IDisposable
{
    private byte* pointer;

    public NativeBuffer(long capacity)
    {
        Capacity = Math.Max(capacity, 1);
        pointer = (byte*)NativeMemory.Alloc((nuint)Capacity);
    }

    public byte* Pointer => pointer;
    public long Capacity { get; private set; }

    public void Resize(long capacity)
    {
        capacity = Math.Max(capacity, 1);
        pointer = (byte*)NativeMemory.Realloc(pointer, (nuint)capacity);
        Capacity = capacity;
    }

    public void Dispose()
    {
        if (pointer is null)
            return;
        NativeMemory.Free(pointer);
        pointer = null;
    }
}
