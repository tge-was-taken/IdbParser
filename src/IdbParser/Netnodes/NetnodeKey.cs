using System.Buffers.Binary;

namespace IdbParser.Netnodes;

/// <summary>
/// Builds and splits ID0 netnode keys: '.' + node id (BE word) + tag + index (BE word) or hash key.
/// </summary>
public static class NetnodeKey
{
    public const byte NodePrefix = (byte)'.';
    public const byte NamePrefix = (byte)'N';

    /// <summary>Longest array key: prefix, two 8-byte words and the tag.</summary>
    public const int MaxArrayKeyLength = 18;

    public static int WriteNode(Span<byte> destination, ulong node, int wordSize)
    {
        destination[0] = NodePrefix;
        WriteWord(destination[1..], node, wordSize);
        return 1 + wordSize;
    }

    public static int WriteTag(Span<byte> destination, ulong node, NetnodeTag tag, int wordSize)
    {
        int n = WriteNode(destination, node, wordSize);
        destination[n] = (byte)tag;
        return n + 1;
    }

    public static int WriteIndex(Span<byte> destination, ulong node, NetnodeTag tag, ulong index, int wordSize)
    {
        int n = WriteTag(destination, node, tag, wordSize);
        WriteWord(destination[n..], index, wordSize);
        return n + wordSize;
    }

    public static int WriteHash(Span<byte> destination, ulong node, NetnodeTag tag, ReadOnlySpan<byte> hashKey, int wordSize)
    {
        int n = WriteTag(destination, node, tag, wordSize);
        hashKey.CopyTo(destination[n..]);
        return n + hashKey.Length;
    }

    /// <summary>Splits a '.' key into node id, tag and the bytes after the tag.</summary>
    public static bool TryParse(ReadOnlySpan<byte> key, int wordSize, out ulong node, out NetnodeTag tag, out ReadOnlySpan<byte> rest)
    {
        node = 0;
        tag = 0;
        rest = default;
        if (key.Length < 2 + wordSize || key[0] != NodePrefix)
            return false;
        node = ReadWord(key[1..], wordSize);
        tag = (NetnodeTag)key[1 + wordSize];
        rest = key[(2 + wordSize)..];
        return true;
    }

    public static void WriteWord(Span<byte> destination, ulong value, int wordSize)
    {
        if (wordSize == 8)
            BinaryPrimitives.WriteUInt64BigEndian(destination, value);
        else
            BinaryPrimitives.WriteUInt32BigEndian(destination, (uint)value);
    }

    public static ulong ReadWord(ReadOnlySpan<byte> source, int wordSize) =>
        wordSize == 8 ? BinaryPrimitives.ReadUInt64BigEndian(source) : BinaryPrimitives.ReadUInt32BigEndian(source);

    /// <summary>Reads a little-endian integer of up to 8 bytes, as altvals and name values are stored.</summary>
    public static ulong ReadLittleEndian(ReadOnlySpan<byte> value)
    {
        if (value.Length >= 8)
            return BinaryPrimitives.ReadUInt64LittleEndian(value);
        ulong result = 0;
        for (int i = value.Length - 1; i >= 0; i--)
            result = (result << 8) | value[i];
        return result;
    }
}
