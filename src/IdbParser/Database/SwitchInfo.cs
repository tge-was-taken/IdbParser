namespace IdbParser.Database;

/// <summary>switch_info_t flags (SWI_* in the SDK's nalt.hpp).</summary>
[Flags]
public enum SwitchFlags : uint
{
    None = 0,
    Sparse = 0x1,
    Values32 = 0x2,
    Jumps32 = 0x4,
    ValuesSplit = 0x8,
    User = 0x10,
    DefaultInTable = 0x20,
    JumpsInverted = 0x40,
    ShiftMask = 0x180,
    ElementBase = 0x200,
    JumpSize = 0x400,
    ValueSize = 0x800,
    Separate = 0x1000,
    Signed = 0x2000,
    Custom = 0x4000,
    Indirect = 0x10000,
    Subtract = 0x20000,
    NoLowCase = 0x40000,
    StandardTable = 0x80000,
    DefaultReturn = 0x100000,
    SelfRelative = 0x200000,
    JumpInstructions = 0x400000,
    Versioned = 0x800000,
}

/// <summary>
/// A switch stored on its indirect jump (spec "Switch information"). Addresses that are absent
/// (BADADDR) are <see cref="ulong.MaxValue"/>.
/// </summary>
public readonly record struct SwitchInfo
{
    public const ulong NoAddress = ulong.MaxValue;

    public SwitchFlags Flags { get; init; }

    /// <summary>Number of cases, default excluded (ncases).</summary>
    public int CaseCount { get; init; }

    /// <summary>Jump table address.</summary>
    public ulong JumpTable { get; init; }

    /// <summary>Value table address for sparse switches, else the lowest case value (lowcase).</summary>
    public ulong Values { get; init; }

    public ulong DefaultJump { get; init; }

    /// <summary>First instruction of the switch idiom.</summary>
    public ulong StartAddress { get; init; }

    /// <summary>Jump table entries of an indirect switch (jcases).</summary>
    public int JumpCaseCount { get; init; }

    /// <summary>Lowest case value of an indirect switch.</summary>
    public long IndirectLowCase { get; init; }

    /// <summary>Base added to the elements (elbase); 0 when <see cref="SwitchFlags.ElementBase"/> is not set.</summary>
    public ulong ElementBase { get; init; }

    /// <summary>Register holding the switch expression, or -1.</summary>
    public int Register { get; init; }

    /// <summary>op_dtype_t of <see cref="Register"/>.</summary>
    public byte RegisterDataType { get; init; }

    /// <summary>Processor module data for custom tables.</summary>
    public ulong Custom { get; init; }

    /// <summary>1, or 2 when <see cref="SwitchFlags.Versioned"/> is set.</summary>
    public int Version { get; init; }

    /// <summary>Address before which the expression is in <see cref="Register"/>.</summary>
    public ulong ExpressionAddress { get; init; }

    /// <summary>Instructions marked as part of the switch.</summary>
    public ulong[] Marks { get; init; }

    public bool IsSparse => (Flags & SwitchFlags.Sparse) != 0;
    public bool IsIndirect => (Flags & SwitchFlags.Indirect) != 0;
    public bool IsSigned => (Flags & SwitchFlags.Signed) != 0;
    public bool HasDefault => DefaultJump != NoAddress;

    /// <summary>Lowest case value: <see cref="IndirectLowCase"/> for indirect switches, else <see cref="Values"/>.</summary>
    public long LowCase => IsIndirect ? IndirectLowCase : (long)Values;

    /// <summary>Jump target = (element &lt;&lt; Shift) + base.</summary>
    public int Shift => (int)((uint)(Flags & SwitchFlags.ShiftMask) >> 7);

    /// <summary>Bytes per jump table element: 1, 2, 4 or 8.</summary>
    public int ElementSize => GetSize(Flags & (SwitchFlags.Jumps32 | SwitchFlags.JumpSize), SwitchFlags.Jumps32, SwitchFlags.JumpSize);

    /// <summary>Bytes per value table element: 1, 2, 4 or 8.</summary>
    public int ValueElementSize => GetSize(Flags & (SwitchFlags.Values32 | SwitchFlags.ValueSize), SwitchFlags.Values32, SwitchFlags.ValueSize);

    /// <summary>Jump table entries, a default entry in the table included.</summary>
    public int JumpTableLength => (IsIndirect ? JumpCaseCount : CaseCount) + ((Flags & SwitchFlags.DefaultInTable) != 0 ? 1 : 0);

    private static int GetSize(SwitchFlags code, SwitchFlags size32, SwitchFlags expand) =>
        code == 0 ? 2 : code == size32 ? 4 : code == expand ? 1 : 8;

    /// <summary>Decodes the supval; <paramref name="wordSize"/> is 4 for IDA1 and 8 for IDA2 databases.</summary>
    public static SwitchInfo Read(ReadOnlySpan<byte> value, int wordSize)
    {
        var reader = new PackedReader(value);
        ulong mask = wordSize == 8 ? ulong.MaxValue : uint.MaxValue;
        ulong ReadAddress(ref PackedReader r) => Normalize(r.ReadEa(wordSize), mask);

        var flags = (SwitchFlags)reader.ReadDd();
        int caseCount = reader.ReadDw();
        ulong jumps = reader.ReadEa(wordSize);
        ulong values = reader.ReadEa(wordSize);
        ulong defaultJump = ReadAddress(ref reader);
        ulong start = ReadAddress(ref reader);
        int jumpCases = (int)reader.ReadDd();
        long indirectLow = SignExtend(reader.ReadEa(wordSize), wordSize);
        ulong elementBase = reader.ReadEa(wordSize);
        int register = (int)reader.ReadDd();
        byte dataType = reader.ReadByte();
        ulong custom = reader.ReadEa(wordSize);
        int version = 1;
        ulong expression = NoAddress;
        ulong[] marks = [];
        if ((flags & SwitchFlags.Versioned) != 0)
        {
            version = (int)reader.ReadDd();
            // Stored + 1, so BADADDR is 0.
            expression = Normalize((reader.ReadEa(wordSize) - 1) & mask, mask);
            marks = new ulong[reader.ReadDd()];
            ulong previous = start;
            for (int i = 0; i < marks.Length; i++)
            {
                previous = (previous + reader.ReadEa(wordSize)) & mask;
                marks[i] = previous;
            }
        }
        if (!reader.IsAtEnd)
            throw new InvalidDataException($"{reader.Remaining} bytes after the switch information");
        return new SwitchInfo
        {
            Flags = flags,
            CaseCount = caseCount,
            JumpTable = jumps,
            Values = values,
            DefaultJump = defaultJump,
            StartAddress = start,
            JumpCaseCount = jumpCases,
            IndirectLowCase = indirectLow,
            ElementBase = elementBase,
            Register = register,
            RegisterDataType = dataType,
            Custom = custom,
            Version = version,
            ExpressionAddress = expression,
            Marks = marks,
        };
    }

    private static ulong Normalize(ulong ea, ulong mask) => ea == mask ? NoAddress : ea;

    private static long SignExtend(ulong value, int wordSize) => wordSize == 8 ? (long)value : (int)(uint)value;
}
