using IdbParser.Database;

namespace IdbParser.Native;

/// <summary>An open database behind an idb_db handle, with the memory for lookup results.</summary>
internal sealed class NativeDatabase(IdbFile file) : IDisposable
{
    public const int SegmentNameSlot = 0;
    public const int SegmentClassSlot = 1;
    public const int FunctionNameSlot = 2;

    private IdbFile? file = file;

    public Scratch Lookup { get; } = new(3);

    public IdbFile File => file ?? throw new InvalidOperationException("the database is closed");

    public bool IsOpen => file is not null;

    public void Dispose()
    {
        file?.Dispose();
        file = null;
        Lookup.Dispose();
    }
}

/// <summary>State behind an idb_cursor. Fails once its database is closed.</summary>
internal abstract class Cursor(NativeDatabase? database, int slots) : IDisposable
{
    protected NativeDatabase? Database { get; } = database;

    protected Scratch Memory { get; } = new(slots);

    protected IdbFile File => Database?.File ?? throw new InvalidOperationException("the cursor has no database");

    public virtual void Dispose() => Memory.Dispose();
}

internal static unsafe class Records
{
    public static void Fill(SegmentTable segments, in Segment segment, Scratch memory, int nameSlot, int classSlot, SegmentRecord* output)
    {
        *output = new SegmentRecord
        {
            Start = segment.Start,
            End = segment.End,
            NameId = segment.NameId,
            ClassId = segment.ClassId,
            OrgBase = segment.OrgBase,
            Selector = segment.Selector,
            Flags = segment.Flags,
            Align = segment.Align,
            Combination = segment.Combination,
            Permissions = segment.Permissions,
            Bitness = segment.Bitness,
            Type = segment.Type,
            Color = segment.Color,
            AddressBits = segment.AddressBits,
            Name = memory.Set(nameSlot, segments.GetName(segment)),
            ClassName = memory.Set(classSlot, segments.GetClass(segment)),
        };
    }

    public static void Fill(NameTable? names, in FunctionChunk chunk, Scratch? memory, int nameSlot, FunctionRecord* output)
    {
        byte* name = null;
        if (names is not null && memory is not null && !chunk.IsTail && names.TryGetName(chunk.Start, out var bytes))
            name = memory.Set(nameSlot, bytes);
        *output = new FunctionRecord
        {
            Start = chunk.Start,
            End = chunk.End,
            Flags = (ulong)chunk.Flags,
            Owner = chunk.Owner,
            FrameNode = chunk.FrameNode,
            FrameSize = chunk.FrameSize,
            ArgsSize = chunk.ArgsSize,
            Color = chunk.Color,
            SavedRegsSize = chunk.SavedRegsSize,
            TailCount = chunk.TailCount,
            IsTail = chunk.IsTail ? (byte)1 : (byte)0,
            Name = name,
        };
    }
}
