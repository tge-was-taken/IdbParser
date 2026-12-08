using System.Runtime.InteropServices;
using System.Text;

namespace IdbParser.Native;

/// <summary>UTF-8 conversion between C strings and .NET, and native allocations the caller frees with idb_free.</summary>
internal static unsafe class Utf8
{
    public static ReadOnlySpan<byte> GetSpan(byte* text) =>
        text is null ? throw new ArgumentNullException(nameof(text)) : MemoryMarshal.CreateReadOnlySpanFromNullTerminated(text);

    public static string GetString(byte* text) => Encoding.UTF8.GetString(GetSpan(text));

    public static string? GetStringOrNull(byte* text) => text is null ? null : Encoding.UTF8.GetString(MemoryMarshal.CreateReadOnlySpanFromNullTerminated(text));

    public static ReadOnlySpan<byte> GetBytes(byte* data, nuint length)
    {
        if (data is null && length != 0)
            throw new ArgumentNullException(nameof(data));
        return length > int.MaxValue ? throw new ArgumentOutOfRangeException(nameof(length)) : new ReadOnlySpan<byte>(data, (int)length);
    }

    /// <summary>NUL terminated copy of <paramref name="text"/> in native memory.</summary>
    public static byte* Allocate(string text, out int length)
    {
        length = Encoding.UTF8.GetByteCount(text);
        byte* memory = (byte*)NativeMemory.Alloc((nuint)length + 1);
        Encoding.UTF8.GetBytes(text, new Span<byte>(memory, length));
        memory[length] = 0;
        return memory;
    }

    /// <summary>Copy of <paramref name="data"/> in native memory, with a NUL after it.</summary>
    public static byte* Allocate(ReadOnlySpan<byte> data)
    {
        byte* memory = (byte*)NativeMemory.Alloc((nuint)data.Length + 1);
        data.CopyTo(new Span<byte>(memory, data.Length));
        memory[data.Length] = 0;
        return memory;
    }

    public static Status Return(string? text, byte** output)
    {
        if (output is null)
            throw new ArgumentNullException(nameof(output));
        *output = null;
        if (text is null)
            return Status.NotFound;
        *output = Allocate(text, out _);
        return Status.Ok;
    }

    public static Status Return(ReadOnlySpan<byte> data, bool found, byte** output, nuint* length)
    {
        if (output is null || length is null)
            throw new ArgumentNullException(nameof(output));
        *output = null;
        *length = 0;
        if (!found)
            return Status.NotFound;
        *output = Allocate(data);
        *length = (nuint)data.Length;
        return Status.Ok;
    }
}

/// <summary>
/// Native memory that a cursor or database reuses for the strings and bytes it hands out. Each
/// value gets its own slot, so one result can carry several strings.
/// </summary>
internal sealed unsafe class Scratch : IDisposable
{
    private readonly byte*[] slots;
    private readonly int[] capacities;

    public Scratch(int slotCount)
    {
        slots = new byte*[slotCount];
        capacities = new int[slotCount];
    }

    public byte* Set(int slot, ReadOnlySpan<byte> data)
    {
        byte* memory = Reserve(slot, data.Length + 1);
        data.CopyTo(new Span<byte>(memory, data.Length));
        memory[data.Length] = 0;
        return memory;
    }

    public byte* Set(int slot, string? text)
    {
        if (text is null)
            return null;
        int length = Encoding.UTF8.GetByteCount(text);
        byte* memory = Reserve(slot, length + 1);
        Encoding.UTF8.GetBytes(text, new Span<byte>(memory, length));
        memory[length] = 0;
        return memory;
    }

    private byte* Reserve(int slot, int size)
    {
        if (capacities[slot] < size)
        {
            int capacity = Math.Max(size, 64);
            slots[slot] = (byte*)NativeMemory.Realloc(slots[slot], (nuint)capacity);
            capacities[slot] = capacity;
        }
        return slots[slot];
    }

    public void Dispose()
    {
        for (int i = 0; i < slots.Length; i++)
        {
            NativeMemory.Free(slots[i]);
            slots[i] = null;
            capacities[i] = 0;
        }
    }
}
