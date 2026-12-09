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
    PurgedOk = 0x4000,
    Tail = 0x8000,
    Lumina = 0x10000,
    Outline = 0x20000,
    Reanalyze = 0x40000,
    Unwind = 0x80000,
    Catch = 0x100000,
    Oversized = 0x200000,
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

    /// <summary>Frame word as stored; <see cref="FrameNode"/> is <see cref="Start"/> when this is start with the top byte set to 1.</summary>
    public ulong FrameRaw { get; init; }

    public ushort PointCount { get; init; }
    public ushort RegisterVariableCount { get; init; }
    public ushort LocalLabelCount { get; init; }
    public ushort RegisterArgumentCount { get; init; }

    /// <summary>Frame pointer delta (fpd).</summary>
    public ulong FramePointerDelta { get; init; }

    /// <summary>Tail chunks: the dw after the owner (referer count).</summary>
    public ushort TailReferers { get; init; }

    /// <summary>Tail chunks: the record stores <see cref="TailReferers"/>.</summary>
    public bool HasTailReferers { get; init; }

    /// <summary>Entry chunks: the record stores the frame fields after the flags.</summary>
    public bool HasFrameFields { get; init; }

    /// <summary>Tail chunks: the dd stored only when <see cref="TailReferers"/> is 0.</summary>
    public uint? TailZeroValue { get; init; }

    /// <summary>The record ends with the full flags as a dq; otherwise only the low 16 bits are stored.</summary>
    public bool HasFullFlags { get; init; }

    /// <summary>Bytes of the record consumed by the decoder; the rest of the raw value is not understood.</summary>
    public int DecodedLength { get; init; }
}

/// <summary>Functions and their chunks from the '$ funcs' netnode.</summary>
public sealed partial class FunctionTable
{
    private const NetnodeTag CommentTag = (NetnodeTag)'C';
    private const NetnodeTag RepeatableCommentTag = (NetnodeTag)'R';
    private const ulong ReferersIndex = 0x7000;

    // A function comment whose value starts with this word continues in the node that follows it.
    private const uint ChainedCommentMarker = 0x01020304;

    private readonly NetnodeStore store;
    private readonly NamedNode funcsLookup;
    private readonly Encoding encoding;
    private readonly ulong netDelta;
    private readonly Func<FlagTable> getFlags;
    private readonly Func<SegmentTable> getSegments;

    internal FunctionTable(NetnodeStore store, Encoding encoding, ulong netDelta, Func<FlagTable> getFlags, Func<SegmentTable> getSegments)
    {
        this.store = store;
        this.encoding = encoding;
        this.netDelta = netDelta;
        this.getFlags = getFlags;
        this.getSegments = getSegments;
        funcsLookup = new NamedNode(store, "$ funcs");
        funcordsLookup = new NamedNode(store, "$ funcords");
        treeLookup = new NamedNode(store, "$ dirtree/funcs");
        vmmLookup = new NamedNode(store, "$ vmm functions");
        ignoreMicroLookup = new NamedNode(store, "$ ignore micro");
    }

    private Netnode funcs => funcsLookup.Get();

    public bool IsPresent => !funcs.IsDefault;

    /// <summary>Every chunk, entries and tails, in address order.</summary>
    public FunctionChunkEnumerator EnumerateChunks() =>
        funcs.IsDefault ? default : new FunctionChunkEnumerator(funcs.EnumerateTag(NetnodeTag.Sup), store.WordSize, entriesOnly: false);

    /// <summary>Function entry chunks only, in address order.</summary>
    public FunctionChunkEnumerator GetEnumerator() =>
        funcs.IsDefault ? default : new FunctionChunkEnumerator(funcs.EnumerateTag(NetnodeTag.Sup), store.WordSize, entriesOnly: true);

    /// <summary>
    /// Tail chunks of the function at <paramref name="start"/>, including tails it shares with
    /// other functions, read from the function's own tail list (S 0x7000 blob of its address node).
    /// </summary>
    public List<FunctionChunk> GetTails(ulong start)
    {
        var tails = new List<FunctionChunk>();
        if (funcs.IsDefault)
            return tails;
        var blob = store.GetNode(start + netDelta).GetBlob(ReferersIndex, NetnodeTag.Sup);
        var reader = new PackedReader(blob);
        int word = store.WordSize;
        ulong previous = 0;
        while (!reader.IsAtEnd)
        {
            ulong tailStart = previous + reader.ReadEa(word);
            ulong size = reader.ReadEa(word);
            previous = tailStart + size;
            if (funcs.TryGetSupval(tailStart, out var value) && TryParse(value, word, out var chunk) && chunk.IsTail)
                tails.Add(chunk);
        }
        return tails;
    }

    /// <summary>Same result as <see cref="GetTails"/> by scanning every chunk; slow, for validation.</summary>
    public List<FunctionChunk> ScanTails(ulong start)
    {
        var tails = new List<FunctionChunk>();
        foreach (var chunk in EnumerateChunks())
        {
            if (chunk.IsTail && (chunk.Owner == start || GetReferers(chunk).Contains(start)))
                tails.Add(chunk);
        }
        return tails;
    }

    /// <summary>
    /// Functions that use a tail chunk: S 0x7000 on the tail's address node, one word per
    /// function, or the owner alone when that record is missing.
    /// </summary>
    public ulong[] GetReferers(in FunctionChunk tail)
    {
        int word = store.WordSize;
        if (!store.GetNode(tail.Start + netDelta).TryGetSupval(ReferersIndex, out var value) || value.Length < word)
            return [tail.Owner];
        var referers = new ulong[value.Length / word];
        for (int i = 0; i < referers.Length; i++)
            referers[i] = NetnodeKey.ReadLittleEndian(value.Slice(i * word, word));
        return referers;
    }

    /// <summary>Stored '$ funcs' record of the chunk at <paramref name="start"/>.</summary>
    public bool TryGetRaw(ulong start, out ReadOnlySpan<byte> raw)
    {
        raw = default;
        return !funcs.IsDefault && funcs.TryGetSupval(start, out raw);
    }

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
                text.Append(encoding.GetString(Netnode.TrimNul(record.Value))).Append('\n');
            return text.ToString();
        }
        return encoding.GetString(CommentTable.TrimText(value));
    }

    /// <summary>
    /// Sets the function comment of the function starting at <paramref name="start"/>; null or
    /// empty deletes it. Text is stored NUL-terminated in the database encoding, at most 1023 bytes.
    /// </summary>
    public void SetComment(ulong start, string? text, bool repeatable)
    {
        if (!TryGetFunction(start, out _))
            throw new InvalidOperationException($"no function starts at 0x{start:X}");
        var tag = repeatable ? RepeatableCommentTag : CommentTag;
        if (string.IsNullOrEmpty(text))
            funcs.DeleteSupval(start, tag);
        else
            funcs.SetSupval(start, CommentTable.EncodeText(text, encoding), tag);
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
                // The owner delta wraps when the tail lies below its owner.
                ulong owner = (start - r.ReadEa(word)) & (word == 8 ? ulong.MaxValue : uint.MaxValue);
                ushort referers = 0;
                uint? zeroValue = null;
                bool hasReferers = !r.IsAtEnd;
                if (hasReferers)
                {
                    referers = r.ReadDw();
                    if (referers == 0 && !r.IsAtEnd)
                        zeroValue = r.ReadDd();
                }
                bool tailFullFlags = !r.IsAtEnd;
                if (tailFullFlags)
                    flags = r.ReadDq();
                chunk = new FunctionChunk(start, end, (FunctionFlags)flags, owner, 0, 0, 0, 0, 0, uint.MaxValue)
                {
                    TailReferers = referers,
                    HasTailReferers = hasReferers,
                    TailZeroValue = zeroValue,
                    HasFullFlags = tailFullFlags,
                    DecodedLength = r.Position,
                };
                return true;
            }

            ulong frameRaw = 0, frame = 0, frameSize = 0, argsSize = 0, fpd = 0;
            ushort savedRegs = 0, tails = 0, points = 0, regVars = 0, labels = 0, regArgs = 0;
            uint color = uint.MaxValue;
            bool fullFlags = false;
            bool hasFrame = !r.IsAtEnd;
            if (hasFrame)
            {
                frameRaw = r.ReadEa(word);
                ulong highBit = 1UL << (word * 8 - 8);
                frame = frameRaw == (start | highBit) ? start : frameRaw;
                frameSize = r.ReadEa(word);
                savedRegs = r.ReadDw();
                argsSize = r.ReadEa(word);
                points = r.ReadDw();
                regVars = r.ReadDw();
                labels = r.ReadDw();
                regArgs = r.ReadDw();
                color = r.ReadDd() - 1;
                tails = r.ReadDw();
                fpd = r.ReadEa(word);
                fullFlags = !r.IsAtEnd;
                if (fullFlags)
                    flags = r.ReadDq();
            }
            chunk = new FunctionChunk(start, end, (FunctionFlags)flags, start, frame, frameSize, savedRegs, argsSize, tails, color)
            {
                FrameRaw = frameRaw,
                PointCount = points,
                RegisterVariableCount = regVars,
                LocalLabelCount = labels,
                RegisterArgumentCount = regArgs,
                FramePointerDelta = fpd,
                HasFrameFields = hasFrame,
                HasFullFlags = fullFlags,
                DecodedLength = r.Position,
            };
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
    private readonly bool entriesOnly;
    private readonly bool active;

    internal FunctionChunkEnumerator(NetnodeEnumerator inner, int wordSize, bool entriesOnly)
    {
        this.inner = inner;
        this.wordSize = wordSize;
        this.entriesOnly = entriesOnly;
        active = true;
    }

    public readonly FunctionChunkEnumerator GetEnumerator() => this;

    public FunctionChunk Current { get; private set; }

    /// <summary>Stored record of <see cref="Current"/>.</summary>
    public readonly ReadOnlySpan<byte> CurrentRaw => inner.Current.Value;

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
            Current = chunk;
            return true;
        }
        return false;
    }

    public void Dispose() => inner.Dispose();
}
