using System.Runtime.InteropServices;

namespace IdbParser.Native;

// Layouts match the structs in include/idbparser.h.

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct OpenOptions
{
    public long InMemoryLimit;
    public long PageReleaseInterval;
    public byte* TempDirectory;
    public byte* TilDirectory;
}

[StructLayout(LayoutKind.Sequential)]
internal struct WriteOptions
{
    public int Compression;
    public int ZlibLevel;
    public int ZstdLevel;
    public byte Reencode;
    public byte RebuildId0;
}

[Flags]
internal enum InfoFields : uint
{
    None = 0,
    ImageBase = 0x1,
    InputSize = 0x2,
    InputCrc32 = 0x4,
    DatabaseVersion = 0x8,
    CreationTime = 0x10,
    MinEa = 0x20,
    MaxEa = 0x40,
    StartEa = 0x80,
    MainEa = 0x100,
    Lflags = 0x200,
}

internal enum InfoString
{
    Path = 0,
    Processor = 1,
    IdaVersion = 2,
    InputPath = 3,
    FileFormat = 4,
    InputMd5 = 5,
    InputSha256 = 6,
}

[StructLayout(LayoutKind.Sequential)]
internal struct InfoRecord
{
    public ulong RootNodeId;
    public ulong ImageBase;
    public ulong InputFileSize;
    public ulong DatabaseVersion;
    public ulong CreationTime;
    public ulong MinEa;
    public ulong MaxEa;
    public ulong StartEa;
    public ulong MainEa;
    public ulong NetDelta;
    public uint InputCrc32;
    public uint Lflags;
    public InfoFields Present;
    public int AppBitness;
    public int WordSize;
    public ushort InfoVersion;
    public ushort HeaderVersion;
    public byte IsBigEndian;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SegmentRecord
{
    public ulong Start;
    public ulong End;
    public ulong NameId;
    public ulong ClassId;
    public ulong OrgBase;
    public ulong Selector;
    public uint Flags;
    public uint Align;
    public uint Combination;
    public uint Permissions;
    public uint Bitness;
    public uint Type;
    public uint Color;
    public int AddressBits;
    public byte* Name;
    public byte* ClassName;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FunctionRecord
{
    public ulong Start;
    public ulong End;
    public ulong Flags;
    public ulong Owner;
    public ulong FrameNode;
    public ulong FrameSize;
    public ulong ArgsSize;
    public uint Color;
    public ushort SavedRegsSize;
    public ushort TailCount;
    public byte IsTail;
    public byte* Name;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CommentRecordNative
{
    public ulong Address;
    public int Kind;
    public int Line;
    public byte* Text;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct TypeRecord
{
    public ulong Ordinal;
    public long Size;
    public uint Flags;
    public int Index;
    public byte* Name;
    public byte* Declaration;
    public byte* Comment;
    public byte* TypeString;
    public nuint TypeStringLength;
    public byte* FieldNames;
    public nuint FieldNamesLength;
    public byte* FieldComments;
    public nuint FieldCommentsLength;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NetnodeRecordNative
{
    public byte Tag;
    public byte HasIndex;
    public ulong Index;
    public byte* SubKey;
    public nuint SubKeyLength;
    public byte* Value;
    public nuint ValueLength;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TilInfoRecord
{
    public uint Format;
    public uint Flags;
    public uint TypeCount;
    public uint SymbolCount;
    public uint MacroCount;
    public uint NextOrdinal;
    public int PointerSize;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct EntryPointRecord
{
    public ulong Ordinal;
    public ulong Address;
    public byte* Name;
    public byte* Forwarder;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ImportRecord
{
    public ulong Address;
    public ulong Ordinal;
    public int ModuleIndex;
    public byte* Module;
    public byte* Name;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SwitchRecord
{
    public ulong JumpTable;
    public ulong Values;
    public ulong DefaultJump;
    public ulong StartAddress;
    public long IndirectLowCase;
    public ulong ElementBase;
    public ulong Custom;
    public ulong ExpressionAddress;
    public uint Flags;
    public int CaseCount;
    public int JumpCaseCount;
    public int Register;
    public int Version;
    public uint MarkCount;
    public int ElementSize;
    public int ValueElementSize;
    public int Shift;
    public byte RegisterDataType;
}
