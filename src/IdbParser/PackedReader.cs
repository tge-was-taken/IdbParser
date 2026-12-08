using System.Buffers.Binary;

namespace IdbParser;

/// <summary>Reads the variable-length big-endian integers used in function, segment and ID2 records.</summary>
public ref struct PackedReader(ReadOnlySpan<byte> data)
{
    private readonly ReadOnlySpan<byte> data = data;

    public int Position { get; private set; }
    public readonly int Remaining => data.Length - Position;
    public readonly bool IsAtEnd => Position >= data.Length;

    /// <summary>32-bit value: 1, 2, 4 or 5 bytes by the top bits of the first byte.</summary>
    public uint ReadDd()
    {
        byte b0 = ReadByte();
        if (b0 < 0x80)
            return b0;
        if (b0 < 0xC0)
            return (uint)(b0 & 0x3F) << 8 | ReadByte();
        if (b0 < 0xE0)
            return (uint)(b0 & 0x1F) << 24 | (uint)ReadByte() << 16 | (uint)ReadByte() << 8 | ReadByte();
        return BinaryPrimitives.ReadUInt32BigEndian(Take(4));
    }

    /// <summary>16-bit value: 1, 2 or 3 bytes.</summary>
    public ushort ReadDw()
    {
        byte b0 = ReadByte();
        if (b0 < 0x80)
            return b0;
        if (b0 < 0xC0)
            return (ushort)((b0 & 0x3F) << 8 | ReadByte());
        return BinaryPrimitives.ReadUInt16BigEndian(Take(2));
    }

    /// <summary>64-bit value: low dd, then high dd.</summary>
    public ulong ReadDq()
    {
        ulong low = ReadDd();
        ulong high = ReadDd();
        return high << 32 | low;
    }

    /// <summary>Address: dq in IDA2 databases (word size 8), dd in IDA1.</summary>
    public ulong ReadEa(int wordSize) => wordSize == 8 ? ReadDq() : ReadDd();

    public void Skip(int count) => Take(count);

    /// <summary>The next <paramref name="count"/> raw bytes.</summary>
    public ReadOnlySpan<byte> ReadBytes(int count) => Take(count);

    public byte ReadByte()
    {
        if (Position >= data.Length)
            ThrowEnd();
        return data[Position++];
    }

    private ReadOnlySpan<byte> Take(int count)
    {
        if (count > data.Length - Position)
            ThrowEnd();
        var result = data.Slice(Position, count);
        Position += count;
        return result;
    }

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    private static void ThrowEnd() => throw new InvalidDataException("packed value runs past the end of the record");
}
