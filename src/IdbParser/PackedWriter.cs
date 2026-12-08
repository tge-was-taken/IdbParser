using System.Buffers.Binary;

namespace IdbParser;

/// <summary>
/// Writes the variable-length big-endian integers read by <see cref="PackedReader"/>, always in
/// the shortest form (spec: Packed integers).
/// </summary>
public ref struct PackedWriter(Span<byte> destination)
{
    public const int MaxDwLength = 3;
    public const int MaxDdLength = 5;
    public const int MaxDqLength = 2 * MaxDdLength;

    private readonly Span<byte> destination = destination;

    public int Position { get; private set; }

    public readonly ReadOnlySpan<byte> Written => destination[..Position];

    public static int GetEaMaxLength(int wordSize) => wordSize == 8 ? MaxDqLength : MaxDdLength;

    public void WriteDd(uint value)
    {
        if (value < 0x80)
        {
            WriteByte((byte)value);
        }
        else if (value < 0x4000)
        {
            var d = Take(2);
            d[0] = (byte)(0x80 | value >> 8);
            d[1] = (byte)value;
        }
        else if (value < 0x2000_0000)
        {
            var d = Take(4);
            BinaryPrimitives.WriteUInt32BigEndian(d, value | 0xC000_0000);
        }
        else
        {
            var d = Take(5);
            d[0] = 0xFF;
            BinaryPrimitives.WriteUInt32BigEndian(d[1..], value);
        }
    }

    public void WriteDw(ushort value)
    {
        if (value < 0x80)
        {
            WriteByte((byte)value);
        }
        else if (value < 0x4000)
        {
            var d = Take(2);
            d[0] = (byte)(0x80 | value >> 8);
            d[1] = (byte)value;
        }
        else
        {
            var d = Take(3);
            d[0] = 0xFF;
            BinaryPrimitives.WriteUInt16BigEndian(d[1..], value);
        }
    }

    /// <summary>64-bit value: low dd, then high dd.</summary>
    public void WriteDq(ulong value)
    {
        WriteDd((uint)value);
        WriteDd((uint)(value >> 32));
    }

    /// <summary>Address: dq when the word size is 8, dd otherwise.</summary>
    public void WriteEa(ulong value, int wordSize)
    {
        if (wordSize == 8)
            WriteDq(value);
        else
            WriteDd((uint)value);
    }

    public void WriteByte(byte value) => Take(1)[0] = value;

    public void WriteBytes(scoped ReadOnlySpan<byte> bytes) => bytes.CopyTo(Take(bytes.Length));

    private Span<byte> Take(int count)
    {
        if (count > destination.Length - Position)
            ThrowFull();
        var result = destination.Slice(Position, count);
        Position += count;
        return result;
    }

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    private static void ThrowFull() => throw new ArgumentException("destination is too small for the packed record");
}
