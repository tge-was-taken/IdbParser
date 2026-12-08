namespace IdbParser.Til;

/// <summary>Type attributes from a TAH (0xFE) or SDACL block: low bits plus optional key/value pairs.</summary>
/// <summary>An extended type attribute: key and raw value bytes.</summary>
public readonly record struct TypeAttribute(string Key, byte[] Value);

public readonly record struct TypeAttributes(uint Bits, TypeAttribute[]? Extras = null)
{
    public int ExtraCount => Extras?.Length ?? 0;

    public byte[]? GetExtra(string key)
    {
        foreach (var extra in Extras ?? [])
        {
            if (extra.Key == key)
                return extra.Value;
        }
        return null;
    }

    public const uint AlignMask = 0x000F;
    public const uint HasExtra = 0x0010;

    /// <summary>Declared alignment in bytes, or 0 when none.</summary>
    public int GetAlignment() => (Bits & AlignMask) == 0 ? 0 : 1 << (int)((Bits & AlignMask) - 1);
}

/// <summary>Reads the encodings used inside type strings and TIL entries (see spec TIL "Type string").</summary>
public ref struct TypeStringReader(ReadOnlySpan<byte> data)
{
    public const byte TahByte = 0xFE;
    public const byte FahByte = 0xFF;

    private readonly ReadOnlySpan<byte> data = data;

    public int Position { get; set; }
    public readonly bool IsAtEnd => Position >= data.Length || data[Position] == 0;
    public readonly int Remaining => data.Length - Position;

    public readonly int Peek() => Position < data.Length ? data[Position] : -1;

    public byte ReadByte()
    {
        if (Position >= data.Length)
            ThrowEnd();
        return data[Position++];
    }

    public ReadOnlySpan<byte> Take(int count)
    {
        if ((uint)count > (uint)Remaining)
            ThrowEnd();
        var result = data.Slice(Position, count);
        Position += count;
        return result;
    }

    /// <summary>dt: 1 or 2 bytes, value stored plus one.</summary>
    public int ReadDt()
    {
        int b0 = ReadByte();
        if (b0 == 0)
            return 0;
        if (b0 < 0x80)
            return b0 - 1;
        int b1 = ReadByte();
        return ((b0 & 0x7F) | b1 << 7) - 1;
    }

    /// <summary>de: 7 bits per byte while bit 7 is set, the last byte gives 6 bits.</summary>
    public uint ReadDe()
    {
        uint value = 0;
        for (int i = 0; i < 5; i++)
        {
            byte b = ReadByte();
            if ((b & 0x80) == 0)
                return value << 6 | (uint)(b & 0x3F);
            value = value << 7 | (uint)(b & 0x7F);
        }
        throw new InvalidDataException("de value longer than 5 bytes");
    }

    /// <summary>
    /// dt count, or for 0x7FFE a following de count. <paramref name="isReference"/> is true only for a
    /// dt of 0; a de count of 0 is an empty type, not a reference.
    /// </summary>
    public uint ReadDtDe(out bool isReference)
    {
        int n = ReadDt();
        isReference = n == 0;
        return n == 0x7FFE ? ReadDe() : (uint)n;
    }

    /// <summary>da: array element count and base, 7 bits per byte.</summary>
    public (uint Count, uint Base) ReadDa()
    {
        uint value = 0;
        int n = 0;
        while (Peek() is int b && b >= 0x80 && n < 4)
        {
            Position++;
            value = value << 7 | (uint)(b & 0x7F);
            n++;
        }
        if (n < 4)
            return (value, 0);
        // A fifth byte splits into base low bits and count high bits; count bytes follow.
        byte z = ReadByte();
        uint arrayBase = z != 0 ? value << 4 | (uint)(z & 0xF) : 0;
        uint count = (uint)(z >> 4) & 7;
        for (int i = 0; i < 4 && Peek() is int c && c >= 0x80; i++)
        {
            Position++;
            count = count << 7 | (uint)(c & 0x7F);
        }
        return (count, arrayBase);
    }

    public ReadOnlySpan<byte> ReadPString() => Take(ReadDt());

    /// <summary>Extended attribute value: dt mask of present bytes, 0x100 inverts, 0x200/0x400 mean -1.</summary>
    public ulong ReadExtAttr()
    {
        int mask = ReadDt();
        if (mask == 0x400)
            return ulong.MaxValue;
        if (mask == 0x200)
            return uint.MaxValue;
        ulong value = 0;
        for (int i = 0; i < 8; i++)
        {
            if ((mask >> i & 1) != 0)
                value |= (ulong)ReadByte() << (i * 8);
        }
        return (mask & 0x100) != 0 ? ~value : value;
    }

    /// <summary>Optional TAH block (starts with 0xFE).</summary>
    public TypeAttributes ReadTah() => Peek() == TahByte ? ReadAttributes() : default;

    /// <summary>Optional SDACL block (first byte 11xx000x).</summary>
    public TypeAttributes ReadSdacl() => IsSdacl(Peek()) ? ReadAttributes() : default;

    public static bool IsSdacl(int b) => b >= 0 && (((b & ~0x30) ^ 0xC0) <= 1);

    private TypeAttributes ReadAttributes()
    {
        byte b0 = ReadByte();
        uint bits = 0;
        if (b0 != TahByte)
            bits = (uint)((b0 & 1) | (b0 >> 3 & 6)) + 1;
        if (b0 == TahByte || bits == 8)
        {
            // Long form: the attribute bits follow in full.
            bits = 0;
            for (int shift = 0; shift < 32; shift += 7)
            {
                byte b = ReadByte();
                bits |= (uint)(b & 0x7F) << shift;
                if ((b & 0x80) == 0)
                    break;
            }
        }
        if ((bits & TypeAttributes.HasExtra) == 0)
            return new TypeAttributes(bits);
        int count = ReadDt();
        var extras = new TypeAttribute[count];
        for (int i = 0; i < count; i++)
        {
            string key = System.Text.Encoding.UTF8.GetString(ReadPString());
            extras[i] = new TypeAttribute(key, ReadPString().ToArray());
        }
        return new TypeAttributes(bits & ~TypeAttributes.HasExtra, extras);
    }

    private static void ThrowEnd() => throw new InvalidDataException("type string ends early");
}
