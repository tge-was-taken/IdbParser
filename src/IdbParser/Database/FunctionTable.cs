using System.Text;
using IdbParser.Netnodes;

namespace IdbParser.Database;

[Flags]
public enum FunctionFlags : ulong
{
    None = 0,
    NoReturn = 0x1,
    Far = 0x2,
    Library = 0x4,
    Static = 0x8,
    Frame = 0x10,
    UserFar = 0x20,
    Hidden = 0x40,
    Thunk = 0x80,
    BottomBp = 0x100,
    NoReturnPending = 0x200,
    SpReady = 0x400,
    FuzzySp = 0x800,
    PrologOk = 0x1000,
    PurgedOk = 0x2000,
    Tail = 0x8000,
    Lumina = 0x10000,
    Outline = 0x20000,
}

/// <summary>
/// One '$ funcs' record (spec: Functions): a function entry chunk, or a tail chunk owned by
/// the function at <see cref="Owner"/>. Frame fields are 0 for tails.
/// </summary>
public readonly record struct FunctionChunk(
    ulong Start,
    ulong End,
    FunctionFlags Flags,
    ulong Owner,
    ulong FrameNode,
    ulong FrameSize,
    ushort SavedRegsSize,
    ulong ArgsSize,
    ushort TailCount,
    uint Color)
{
    public bool IsTail => (Flags & FunctionFlags.Tail) != 0;
}

/// <summary>Functions and their chunks from the '$ funcs' netnode.</summary>
public sealed class FunctionTable
{
    private const NetnodeTag CommentTag = (NetnodeTag)'C';
    private const NetnodeTag RepeatableCommentTag = (NetnodeTag)'R';

    // A function comment whose value starts with this word continues in the node that follows it.
    private const uint ChainedCommentMarker = 0x01020304;

    private readonly NetnodeStore store;
    private readonly Netnode funcs;

    internal FunctionTable(NetnodeStore store)
    {
        this.store = store;
        store.TryGetNode("$ funcs", out funcs);
    }

    public bool IsPresent => !funcs.IsDefault;

    /// <summary>Every chunk, entries and tails, in address order.</summary>
    public FunctionChunkEnumerator EnumerateChunks() =>
        funcs.IsDefault ? default : new FunctionChunkEnumerator(funcs.EnumerateTag(NetnodeTag.Sup), store.WordSize, tailsOnly: false, entriesOnly: false, owner: 0);

    /// <summary>Function entry chunks only, in address order.</summary>
    public FunctionChunkEnumerator GetEnumerator() =>
        funcs.IsDefault ? default : new FunctionChunkEnumerator(funcs.EnumerateTag(NetnodeTag.Sup), store.WordSize, tailsOnly: false, entriesOnly: true, owner: 0);

    /// <summary>Tail chunks owned by the function at <paramref name="owner"/>. Scans all chunks.</summary>
    public FunctionChunkEnumerator EnumerateTails(ulong owner) =>
        funcs.IsDefault ? default : new FunctionChunkEnumerator(funcs.EnumerateTag(NetnodeTag.Sup), store.WordSize, tailsOnly: true, entriesOnly: false, owner: owner);

    /// <summary>Chunk that contains <paramref name="ea"/>.</summary>
    public bool TryFindChunk(ulong ea, out FunctionChunk chunk)
    {
        chunk = default;
        if (funcs.IsDefault)
            return false;
        ulong next = ea + 1;
        if (next == 0 ? !funcs.TryGetLastIndex(NetnodeTag.Sup, out ulong start) : !funcs.TryGetPrevIndex(NetnodeTag.Sup, next, out start))
            return false;
        if (!funcs.TryGetSupval(start, out var value) || !TryParse(value, store.WordSize, out chunk))
            return false;
        return ea < chunk.End;
    }

    /// <summary>Function that contains <paramref name="ea"/> in its entry chunk or one of its tails.</summary>
    public bool TryFind(ulong ea, out FunctionChunk function)
    {
        if (!TryFindChunk(ea, out function))
            return false;
        if (!function.IsTail)
            return true;
        return TryGetFunction(function.Owner, out function);
    }

    /// <summary>Function whose entry chunk starts at <paramref name="start"/>.</summary>
    public bool TryGetFunction(ulong start, out FunctionChunk function)
    {
        function = default;
        return !funcs.IsDefault && funcs.TryGetSupval(start, out var value) && TryParse(value, store.WordSize, out function) && !function.IsTail;
    }

    /// <summary>Function comment ('$ funcs' tag 'C' or 'R' at the function start).</summary>
    public string? GetComment(ulong start, bool repeatable)
    {
        if (funcs.IsDefault || !funcs.TryGetSupval(start, out var value, repeatable ? RepeatableCommentTag : CommentTag))
            return null;
        int word = store.WordSize;
        if (value.Length >= 2 * word && NetnodeKey.ReadLittleEndian(value[..4]) == ChainedCommentMarker)
        {
            ulong node = NetnodeKey.ReadLittleEndian(value.Slice(word, word));
            var text = new StringBuilder();
            foreach (var record in store.GetNode(node).EnumerateTag(NetnodeTag.Sup))
                text.Append(Encoding.UTF8.GetString(Netnode.TrimNul(record.Value))).Append('\n');
            return text.ToString();
        }
        return Encoding.UTF8.GetString(CommentTable.TrimText(value));
    }

    internal static bool TryParse(ReadOnlySpan<byte> value, int word, out FunctionChunk chunk)
    {
        chunk = default;
        try
        {
            var r = new PackedReader(value);
            ulong start = r.ReadEa(word);
            ulong end = start + r.ReadEa(word);
            ulong flags = r.ReadDw();
            if ((flags & (ulong)FunctionFlags.Tail) != 0)
            {
                ulong owner = start - r.ReadEa(word);
                if (!r.IsAtEnd && r.ReadDw() == 0 && !r.IsAtEnd)
                    r.ReadDd();
                if (!r.IsAtEnd)
                    flags = r.ReadDq();
                chunk = new FunctionChunk(start, end, (FunctionFlags)flags, owner, 0, 0, 0, 0, 0, uint.MaxValue);
                return true;
            }

            ulong frame = 0, frameSize = 0, argsSize = 0;
            ushort savedRegs = 0, tails = 0;
            uint color = uint.MaxValue;
            if (!r.IsAtEnd)
            {
                frame = r.ReadEa(word);
                ulong highBit = 1UL << (word * 8 - 8);
                if (frame == (start | highBit))
                    frame = start;
                frameSize = r.ReadEa(word);
                savedRegs = r.ReadDw();
                argsSize = r.ReadEa(word);
                r.ReadDw(); // points
                r.ReadDw(); // register variables
                r.ReadDw(); // local labels
                r.ReadDw(); // register arguments
                color = r.ReadDd() - 1;
                tails = r.ReadDw();
                r.ReadEa(word); // frame pointer delta
                if (!r.IsAtEnd)
                    flags = r.ReadDq();
            }
            chunk = new FunctionChunk(start, end, (FunctionFlags)flags, start, frame, frameSize, savedRegs, argsSize, tails, color);
            return true;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }
}

public ref struct FunctionChunkEnumerator
{
    private NetnodeEnumerator inner;
    private readonly int wordSize;
    private readonly bool tailsOnly;
    private readonly bool entriesOnly;
    private readonly ulong owner;
    private readonly bool active;

    internal FunctionChunkEnumerator(NetnodeEnumerator inner, int wordSize, bool tailsOnly, bool entriesOnly, ulong owner)
    {
        this.inner = inner;
        this.wordSize = wordSize;
        this.tailsOnly = tailsOnly;
        this.entriesOnly = entriesOnly;
        this.owner = owner;
        active = true;
    }

    public readonly FunctionChunkEnumerator GetEnumerator() => this;

    public FunctionChunk Current { get; private set; }

    public bool MoveNext()
    {
        if (!active)
            return false;
        while (inner.MoveNext())
        {
            var record = inner.Current;
            if (!record.HasIndex || !FunctionTable.TryParse(record.Value, wordSize, out var chunk))
                continue;
            if (entriesOnly && chunk.IsTail)
                continue;
            if (tailsOnly && (!chunk.IsTail || chunk.Owner != owner))
                continue;
            Current = chunk;
            return true;
        }
        return false;
    }

    public void Dispose() => inner.Dispose();
}
