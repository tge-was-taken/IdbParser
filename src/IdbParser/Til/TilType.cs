namespace IdbParser.Til;

public enum TypeKind : byte
{
    Unknown,
    Void,
    Integer,
    Bool,
    Float,
    Pointer,
    Array,
    Function,
    Struct,
    Union,
    Enum,
    Reference,
    Bitfield,
}

public enum IntegerSign : byte
{
    Unknown,
    Signed,
    Unsigned,
}

public enum ReferenceKind : byte
{
    Typedef,
    Struct,
    Union,
    Enum,
}

public enum PointerWidth : byte
{
    Default,
    Near,
    Far,
}

public enum PointerModifier : byte
{
    None,
    Ptr32,
    Ptr64,
    Restrict,
}

public enum CallingConvention : byte
{
    Invalid = 0x0,
    Unknown = 0x1,
    VoidArg = 0x2,
    Cdecl = 0x3,
    Ellipsis = 0x4,
    Stdcall = 0x5,
    Pascal = 0x6,
    Fastcall = 0x7,
    Thiscall = 0x8,
    Swift = 0x9,
    Golang = 0xB,
    Reserved3 = 0xC,
    UserVars = 0xD,
    UserPurge = 0xE,
    UserCall = 0xF,
}

public enum CallMethod : byte
{
    Default,
    Near,
    Far,
    Interrupt,
}

/// <summary>Function type flags (FTI_* values in the SDK).</summary>
[Flags]
public enum FunctionAttributes : ushort
{
    None = 0,
    Spoiled = 0x0001,
    NoReturn = 0x0002,
    Pure = 0x0004,
    High = 0x0008,
    Static = 0x0010,
    Virtual = 0x0020,
    ExplicitLocations = 0x0200,
    Const = 0x0400,
    Constructor = 0x0800,
    Destructor = 0x1000,
}

public enum EnumFormat : byte
{
    Hex,
    Char,
    SignedDecimal,
    UnsignedDecimal,
}

/// <summary>Decoded type string. Subclasses hold the data for each <see cref="TypeKind"/>.</summary>
public abstract class TilType
{
    public abstract TypeKind Kind { get; }
    public bool IsConst { get; init; }
    public bool IsVolatile { get; init; }

    /// <summary>First byte of the type: base type, flags, const and volatile bits.</summary>
    public byte TypeByte { get; internal set; }

    /// <summary>The TAH or SDACL block that belongs to this type, as decoded; default when absent.</summary>
    public TypeAttributes Tah { get; internal set; }

    /// <summary>Byte range of this type in the decoded type string.</summary>
    public int SourceOffset { get; internal set; }

    public int SourceLength { get; internal set; }

    /// <summary>On a decoded root type: name strings stored with the entry, trailing empty ones included.</summary>
    public int StoredNameCount { get; internal set; }

    /// <summary>On a decoded root type: comment strings stored with the entry, trailing empty ones included.</summary>
    public int StoredCommentCount { get; internal set; }
}

/// <summary>Void, unknown, integer, bool and float. <see cref="Size"/> is 0 when it follows the TIL defaults.</summary>
public sealed class BasicType(TypeKind kind, int size) : TilType
{
    public override TypeKind Kind { get; } = kind;
    public int Size { get; } = size;
    public IntegerSign Sign { get; init; }
    public bool IsChar { get; init; }
    public bool IsSegmentRegister { get; init; }

    /// <summary>For <see cref="TypeKind.Integer"/>: the plain "int" type (size from the TIL header).</summary>
    public bool IsInt { get; init; }

    /// <summary>For <see cref="TypeKind.Float"/>: long double, or the processor float of variable size.</summary>
    public bool IsLongDouble { get; init; }
    public bool IsSpecialFloat { get; init; }
}

public sealed class PointerType(TilType target) : TilType
{
    public override TypeKind Kind => TypeKind.Pointer;
    public TilType Target { get; } = target;
    public PointerWidth Width { get; init; }
    public PointerModifier Modifier { get; init; }

    /// <summary>__closure: the type of the closure object (only for pointers to functions).</summary>
    public TilType? Closure { get; init; }

    /// <summary>Explicit pointer size in bytes (based pointers), or 0.</summary>
    public int ExplicitSize { get; init; }

    /// <summary>__shifted(Parent, Delta).</summary>
    public TilType? ShiftedParent { get; init; }
    public uint ShiftedDelta { get; init; }

    /// <summary>For an argument declared as an array: the typedef name it had ("__org_typedef").</summary>
    public string? OriginalTypedef { get; init; }

    /// <summary>For an argument declared as an array: its element count, 0 for "[]" ("__org_arrdim").</summary>
    public uint? OriginalArrayCount { get; init; }

    public PointerType WithModifiers(bool isConst, bool isVolatile) => new(Target)
    {
        Width = Width,
        Modifier = Modifier,
        Closure = Closure,
        ExplicitSize = ExplicitSize,
        ShiftedParent = ShiftedParent,
        ShiftedDelta = ShiftedDelta,
        OriginalTypedef = OriginalTypedef,
        OriginalArrayCount = OriginalArrayCount,
        IsConst = IsConst || isConst,
        IsVolatile = IsVolatile || isVolatile,
        Tah = Tah,
    };
}

public sealed class ArrayType(TilType element, uint count) : TilType
{
    public override TypeKind Kind => TypeKind.Array;
    public TilType Element { get; } = element;
    public uint Count { get; } = count;
    public uint Base { get; init; }
    public int Alignment { get; init; }
}

public enum ArgLocationKind : byte
{
    None,
    Stack,
    Scattered,
    Register,
    RegisterPair,
    RegisterRelative,
    Static,
}

/// <summary>
/// Where a usercall argument or return value is passed (spec TIL "Argument locations"). Register numbers
/// index the processor's register names (<see cref="RegisterNames"/>).
/// </summary>
public readonly record struct ArgLocation
{
    public ArgLocationKind Kind { get; init; }

    /// <summary>Register, the low register of a pair, or the base of a register-relative location.</summary>
    public int Register { get; init; }

    /// <summary>The high register of a pair.</summary>
    public int Register2 { get; init; }

    /// <summary>Byte offset of the value inside <see cref="Register"/>.</summary>
    public int RegisterOffset { get; init; }

    /// <summary>Stack offset, register-relative displacement, or static address.</summary>
    public long Offset { get; init; }

    /// <summary>Scattered location: the pieces in order.</summary>
    public ArgLocationPart[]? Parts { get; init; }

    /// <summary>Stored in the 0xFF form even though a short form exists.</summary>
    public bool IsLongForm { get; init; }

    /// <summary>
    /// Short stack form (0x80): the offset is not stored. IDA reads it as 0 when the function has
    /// FTI_EXPLOCS and computes it from the preceding stack arguments otherwise.
    /// </summary>
    public bool IsImplicitStack => Kind == ArgLocationKind.Stack && !IsLongForm && Offset == 0;

    public static ArgLocation FromRegister(int register, int offset = 0) =>
        new() { Kind = ArgLocationKind.Register, Register = register, RegisterOffset = offset };

    public static ArgLocation FromRegisterPair(int low, int high) =>
        new() { Kind = ArgLocationKind.RegisterPair, Register = low, Register2 = high };

    public static ArgLocation FromStack(long offset) => new() { Kind = ArgLocationKind.Stack, Offset = offset, IsLongForm = offset != 0 };
}

/// <summary>A piece of a scattered location: <see cref="Size"/> bytes at <see cref="Offset"/> in the value.</summary>
public readonly record struct ArgLocationPart(ArgLocation Location, int Offset, int Size);

public sealed class FunctionArg(string? name, TilType type)
{
    public string? Name { get; } = name;
    public TilType Type { get; } = type;
    public string? Comment { get; init; }

    /// <summary>Stored comment bytes when they start with a control byte (a tagged value, not text); Comment is null then.</summary>
    public byte[]? RawComment { get; init; }
    public ArgLocation? Location { get; init; }

    public const uint HiddenFlag = 0x1;
    public const uint ArrayFlag = 0x8;

    /// <summary>funcarg flags: 1 hidden, 2 return pointer, 4 struct pointer, 8 array pointer, 0x10 unused.</summary>
    public uint Flags { get; init; }
}

public readonly record struct SpoiledRegister(ushort Register, byte Size);

public sealed class FunctionType(CallingConvention callingConvention, TilType returnType, FunctionArg[] args) : TilType
{
    public override TypeKind Kind => TypeKind.Function;
    public CallingConvention CallingConvention { get; } = callingConvention;
    public TilType ReturnType { get; } = returnType;
    public FunctionArg[] Args { get; } = args;
    public CallMethod Method { get; init; }
    public FunctionAttributes Attributes { get; init; }
    public SpoiledRegister[] Spoiled { get; init; } = [];
    public ArgLocation? ReturnLocation { get; init; }

    /// <summary>Raw cm byte (pointer size, model, calling convention).</summary>
    public byte Cm { get; init; }

    /// <summary>All function attribute bits from the spoiled-register prefix; <see cref="Attributes"/> is the low 16.</summary>
    public uint RawAttributes { get; init; }

    public bool HasEllipsis => CallingConvention is CallingConvention.Ellipsis or CallingConvention.UserVars;
}

/// <summary>
/// How a member value is shown (value_repr_t): Bits low 4 bits are the kind (1 bin, 2 oct, 3 hex,
/// 4 dec, 5 float, 6 char, 7 segment, 8 enum, 9 offset, 0xA string, 0xB struct offset, 0xC custom),
/// plus 0x100 invert sign, 0x200 invert bits, 0x400 signed, 0x800 leading zeros, 0x1000 table form.
/// </summary>
public readonly record struct ValueRepr(ulong Bits, uint Info, ulong Target, ulong Delta)
{
    public int GetKind() => (int)(Bits & 0xF);

    /// <summary>Offset kind: the refinfo base, absent when the flags have 0x10 or 0x1000.</summary>
    public ulong? Base { get; init; }

    /// <summary>The three de values of the table form (bit 0x1000); null without it.</summary>
    public (uint, uint, uint)? Table { get; init; }
}

public sealed class UdtMember(string? name, TilType type) : TypeMember(name)
{
    public TilType Type { get; } = type;
    public ValueRepr? Repr { get; init; }
    public int Alignment { get; init; }
    public uint Attributes { get; init; }

    /// <summary>The member's SDACL block as decoded, extras included; default when absent.</summary>
    public TypeAttributes MemberAttributes { get; init; }

    /// <summary>Bit offset for fixed-layout structs, else -1 (computed by the layout).</summary>
    public long FixedOffset { get; init; } = -1;

    public bool IsBaseClass => (Attributes & UdtType.FieldBaseClass) != 0;
    public bool IsVftable => (Attributes & UdtType.FieldVftable) != 0;
    public bool IsGap => (Attributes & UdtType.FieldGap) != 0;
}

public sealed class UdtType(bool isUnion, UdtMember[] members) : TilType
{
    public const uint UdtMsStruct = 0x0020;
    public const uint UdtUnaligned = 0x0040;
    public const uint UdtCppObject = 0x0080;
    public const uint UdtVftable = 0x0100;
    public const uint UdtMemberRepr = 0x0200;
    public const uint UdtFixed = 0x0400;
    public const uint FieldBaseClass = 0x0020;
    public const uint FieldUnaligned = 0x0040;
    public const uint FieldVirtualBase = 0x0080;
    public const uint FieldVftable = 0x0100;
    public const uint FieldMethod = 0x0200;
    public const uint FieldGap = 0x0400;

    public override TypeKind Kind => IsUnion ? TypeKind.Union : TypeKind.Struct;
    public bool IsUnion { get; } = isUnion;
    public UdtMember[] Members { get; } = members;

    /// <summary>Packing in bytes from the member count field (#pragma pack), or 0 for the default.</summary>
    public int Pack { get; init; }

    /// <summary>Declared alignment in bytes (__declspec(align)), or 0.</summary>
    public int Alignment { get; init; }
    public uint Attributes { get; init; }

    /// <summary>Total size in bytes for fixed-layout structs, else -1.</summary>
    public long FixedSize { get; init; } = -1;

    public bool IsFixed => (Attributes & UdtFixed) != 0;

    /// <summary>Decoded from the TIL entry named <c>__n128</c>, which IDA aligns by name.</summary>
    internal bool IsNamedN128 { get; set; }
}

public sealed class EnumMember(string? name, ulong value) : TypeMember(name)
{
    public ulong Value { get; } = value;

    /// <summary>Value as accumulated from the stored deltas, before masking to the enum size.</summary>
    public ulong StoredValue { get; init; } = value;

    /// <summary>For bitmask enums: the mask this member belongs to.</summary>
    public ulong Mask { get; init; }
    public bool IsMask { get; init; }
}

public sealed class EnumType(EnumMember[] members) : TilType
{
    public const uint Enum64Bit = 0x0020;
    public const uint EnumUnsigned = 0x0040;
    public const uint EnumSigned = 0x0080;
    public const uint EnumOctal = 0x0100;
    public const uint EnumBinary = 0x0200;
    public const uint EnumNumberSign = 0x0400;
    public const uint EnumLeadingZero = 0x0800;

    public override TypeKind Kind => TypeKind.Enum;
    public EnumMember[] Members { get; } = members;
    public bool IsBitmask { get; init; }

    /// <summary>Storage size in bytes, or 0 for the TIL default enum size.</summary>
    public int StorageSize { get; init; }
    public EnumFormat Format { get; init; }
    public uint Attributes { get; init; }

    /// <summary>Raw bte byte: size code, bitmask flag, format.</summary>
    public byte Bte { get; init; }
}

/// <summary>Named or ordinal reference: a typedef, or a struct/union/enum declared elsewhere.</summary>
public sealed class ReferenceType(ReferenceKind referenceKind, string? name, uint ordinal) : TilType
{
    public override TypeKind Kind => TypeKind.Reference;
    public ReferenceKind ReferenceKind { get; } = referenceKind;

    /// <summary>Name, or null for a reference by ordinal.</summary>
    public string? Name { get; } = name;
    public uint Ordinal { get; } = ordinal;

    /// <summary>Struct, union or enum reference whose payload is '=' + p_string name.</summary>
    public bool IsTypeStringPayload { get; init; }
}

public sealed class BitfieldType(int width, bool isUnsigned, int storageSize) : TilType
{
    public override TypeKind Kind => TypeKind.Bitfield;
    public int Width { get; } = width;
    public bool IsUnsigned { get; } = isUnsigned;
    public int StorageSize { get; } = storageSize;
}

public abstract class TypeMember(string? name)
{
    public string? Name { get; } = name;
    public string? Comment { get; init; }

    /// <summary>Stored comment bytes when they start with a control byte (a tagged value, not text); Comment is null then.</summary>
    public byte[]? RawComment { get; init; }
}
