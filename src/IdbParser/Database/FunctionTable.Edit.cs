using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using IdbParser.Netnodes;

namespace IdbParser.Database;

/// <summary>
/// Function edits (spec: Function edits). Each one keeps '$ funcs', the ID1 function bit, the
/// address node records of the function, '$ funcords' and '$ dirtree/funcs' consistent, as IDA 9.3
/// does for the same edit. An edit that would have to drop data it cannot update throws and
/// changes nothing.
/// </summary>
public sealed partial class FunctionTable
{
    private const ulong PointsIndex = 0x1000;
    private const ulong RegisterVariablesIndex = 0x4000;
    private const ulong LocalLabelsIndex = 0x5000;
    private const ulong RegisterArgumentsIndex = 0x6000;
    private const ulong TailsIndex = 0x7000;
    private const ulong ArrayEnd = 0x8000;
    private const ulong FrameTypeIndex = 0x10A000;
    private const ulong FrameTypeEnd = 0x11A000;
    private const ulong RepeatableCommentIndex = 1;
    private const ulong AflagsIndex = 8;
    private const ulong LocalNameFlag = 0x4000;

    // Operand types 2 and up (one nibble each, from bit 0) of an instruction: dd at S 37.
    private const ulong ExtraOperandTypesIndex = 0x25;
    private const uint StackVariable = 0xB;
    private const NetnodeTag IgnoreMicroTag = 0;

    /// <summary>Flags IDA gives a function it creates with autoanalysis off.</summary>
    public const FunctionFlags DefaultFlags = FunctionFlags.NoReturnPending | FunctionFlags.PurgedOk;

    private const FunctionFlags BoundsChangeClears = FunctionFlags.SpReady | FunctionFlags.PrologOk;

    // Processor and analysis nodes with records at the function start that IDA deletes with the function.
    private static readonly (string Node, NetnodeTag[] Tags)[] PerFunctionNodes =
    [
        ("$ vmm functions", [(NetnodeTag)'f', (NetnodeTag)'s']),
        ("$ toc", [(NetnodeTag)'G', (NetnodeTag)'s']),
    ];

    private readonly NamedNode funcordsLookup;
    private readonly NamedNode treeLookup;
    private readonly FolderTreeEdits treeEdits = new();
    private readonly NamedNode vmmLookup;
    private readonly NamedNode ignoreMicroLookup;

    /// <summary>
    /// Creates a function over [<paramref name="start"/>, <paramref name="end"/>) without a frame.
    /// The range must be code in one segment and outside every chunk. A repeatable comment at the
    /// start becomes the repeatable function comment, as in IDA.
    /// </summary>
    public void CreateFunction(ulong start, ulong end, FunctionFlags flags = DefaultFlags)
    {
        if ((flags & FunctionFlags.Tail) != 0)
            throw new ArgumentException("the tail flag is set", nameof(flags));
        var funcsNode = RequireFuncsNode();
        CheckCodeRange(start, end, extendsFrom: null);
        var order = LoadOrder();
        var tree = LoadTree();
        if (TryGetFunction(start, out _))
            throw new InvalidOperationException($"a function starts at 0x{start:X}");

        var node = store.GetNode(start + netDelta);
        if (node.TryGetSupval(RepeatableCommentIndex, out var comment))
        {
            funcsNode.SetSupval(start, comment, RepeatableCommentTag);
            node.DeleteSupval(RepeatableCommentIndex);
            UpdateCommentFlag(start, node);
        }
        var chunk = new FunctionChunk(start, end, flags, start, 0, 0, 0, 0, 0, uint.MaxValue)
        {
            FrameRaw = NoFrame,
            HasFrameFields = true,
            HasFullFlags = true,
        };
        WriteChunk(funcsNode, chunk);
        // An unnamed function start gets a dummy name (sub_...), as in IDA.
        var flagTable = getFlags();
        bool named = flagTable.TryGetFlags(start, out uint startFlags) && (startFlags & ByteFlags.HasName) != 0;
        flagTable.UpdateFlags(start, 0, ByteFlags.FunctionStart | (named ? 0 : ByteFlags.HasDummyName));
        order?.Insert(start);
        tree?.AddToRoot(start);
        tree?.Save();
    }

    /// <summary>
    /// Deletes the function at <paramref name="start"/> as IDA does: its record, frame, stack
    /// points, register variables and arguments, local labels, regular comment and stack variable
    /// operands; the repeatable comment moves to the start address. Tails used by no other function
    /// are deleted; shared tails lose this referer and get a new owner when this was the owner.
    /// </summary>
    public void DeleteFunction(ulong start)
    {
        var funcsNode = RequireFuncsNode();
        if (!TryGetFunction(start, out var function))
            throw new InvalidOperationException($"no function starts at 0x{start:X}");
        var node = store.GetNode(start + netDelta);
        var frame = GetFrameNodes(function);
        bool moveComment = funcsNode.TryGetSupval(start, out _, RepeatableCommentTag);
        if (moveComment && node.TryGetSupval(RepeatableCommentIndex, out _))
            throw new InvalidOperationException($"0x{start:X} has a repeatable comment of its own and a repeatable function comment");
        var order = LoadOrder();
        var tree = LoadTree();
        var tails = GetFunctionTails(function);

        var flags = getFlags();
        // Stack variables go in every chunk, shared tails included; IDA does the same.
        var cleared = new List<(ulong Start, ulong End)> { (function.Start, function.End) };
        var deleted = new List<(ulong Start, ulong End)> { (function.Start, function.End) };
        foreach (var tail in tails)
        {
            cleared.Add((tail.Start, tail.End));
            var referers = GetReferers(tail);
            if (referers.Length <= 1)
            {
                deleted.Add((tail.Start, tail.End));
                funcsNode.DeleteSupval(tail.Start);
                store.GetNode(tail.Start + netDelta).DeleteSupval(TailsIndex);
                continue;
            }
            var remaining = Array.FindAll(referers, r => r != start);
            WriteReferers(funcsNode, tail, remaining, tail.Owner == start ? remaining[0] : tail.Owner);
        }

        foreach (var (first, end) in cleared)
            ClearStackVariables(first, end);
        foreach (var (first, end) in deleted)
            DeleteIgnoreMicro(first, end);
        flags.UpdateFlags(start, ByteFlags.FunctionStart, 0);
        ClearLocalLabelFlags(node, start);
        DeleteRange(node, PointsIndex, PointsIndex + 0x1000);
        DeleteRange(node, RegisterVariablesIndex, ArrayEnd);
        DeleteRange(node, FrameTypeIndex, FrameTypeEnd);
        foreach (ulong id in frame)
            DeleteNodeWithXrefs(store.GetNode(id));
        foreach (var (name, tags) in PerFunctionNodes)
        {
            if (!store.TryGetNode(name, out var perFunction))
                continue;
            foreach (var tag in tags)
                perFunction.DeleteSupval(start, tag);
        }
        if (funcsNode.TryGetSupval(start, out var repeatable, RepeatableCommentTag))
        {
            node.SetSupval(RepeatableCommentIndex, repeatable);
            funcsNode.DeleteSupval(start, RepeatableCommentTag);
            UpdateCommentFlag(start, node);
        }
        funcsNode.DeleteSupval(start, CommentTag);
        funcsNode.DeleteSupval(start);
        order?.Remove(start);
        tree?.Remove(start);
        tree?.Save();
    }

    /// <summary>
    /// Moves the end of the function at <paramref name="start"/>. Stack points past the new end are
    /// dropped and the SP and prolog analysis flags cleared, as in IDA. A shrink that would remove
    /// code IDA re-analyzes (stack variables in the removed part, or a frame stored in the pre-9.0
    /// form) is refused.
    /// </summary>
    public void SetEnd(ulong start, ulong end)
    {
        var funcsNode = RequireFuncsNode();
        if (!TryGetFunction(start, out var function))
            throw new InvalidOperationException($"no function starts at 0x{start:X}");
        if (end == function.End)
            return;
        CheckCodeRange(start, end, extendsFrom: function);
        if (end < function.End)
            CheckFrameOfRemovedRange(function, end, function.End);
        var node = store.GetNode(start + netDelta);
        var points = ReadPoints(node, start);
        int kept = points.FindAll(p => p.Ea < end || !Contains(function, p.Ea)).Count;
        if (kept != points.Count)
        {
            points.RemoveAll(p => p.Ea >= end && Contains(function, p.Ea));
            WritePoints(node, start, points);
        }
        WriteChunk(funcsNode, function with
        {
            End = end,
            Flags = function.Flags & ~BoundsChangeClears,
            PointCount = (ushort)points.Count,
        });
        UpdateVmmSize(start, end - start);
    }

    /// <summary>Replaces the flags of the function at <paramref name="start"/>.</summary>
    public void SetFlags(ulong start, FunctionFlags flags)
    {
        var funcsNode = RequireFuncsNode();
        if (!TryGetFunction(start, out var function))
            throw new InvalidOperationException($"no function starts at 0x{start:X}");
        if ((flags & FunctionFlags.Tail) != 0)
            throw new ArgumentException("the tail flag is set", nameof(flags));
        if ((ulong)flags > ushort.MaxValue && !function.HasFullFlags)
            throw new InvalidOperationException($"the record of 0x{start:X} stores 16 flag bits only");
        WriteChunk(funcsNode, function with { Flags = flags });
    }

    /// <summary>
    /// Adds the tail [<paramref name="tailStart"/>, <paramref name="tailEnd"/>) to the function at
    /// <paramref name="start"/>. The range must be code outside every chunk, or exactly an existing
    /// tail of another function, which then becomes shared.
    /// </summary>
    public void AppendTail(ulong start, ulong tailStart, ulong tailEnd)
    {
        var funcsNode = RequireFuncsNode();
        if (!TryGetFunction(start, out var function))
            throw new InvalidOperationException($"no function starts at 0x{start:X}");
        var tails = GetFunctionTails(function);
        if (tails.Exists(t => t.Start == tailStart))
            throw new InvalidOperationException($"0x{tailStart:X} is already a tail of 0x{start:X}");
        if (TryFindChunk(tailStart, out var existing) && existing.Start == tailStart && existing.IsTail)
        {
            if (existing.End != tailEnd)
                throw new InvalidOperationException($"the tail at 0x{tailStart:X} ends at 0x{existing.End:X}");
            var referers = new List<ulong>(GetReferers(existing)) { start };
            referers.Sort();
            WriteReferers(funcsNode, existing, [.. referers], existing.Owner);
            tails.Add(existing);
        }
        else
        {
            CheckCodeRange(tailStart, tailEnd, extendsFrom: null);
            var tail = new FunctionChunk(tailStart, tailEnd, FunctionFlags.Tail, start, 0, 0, 0, 0, 0, uint.MaxValue)
            {
                HasTailReferers = true,
                TailZeroValue = 1,
                HasFullFlags = true,
            };
            WriteChunk(funcsNode, tail);
            WriteReferers(funcsNode, tail, [start], start);
            tails.Add(tail);
        }
        WriteTailList(start, tails);
        WriteChunk(funcsNode, function with
        {
            Flags = function.Flags & ~BoundsChangeClears,
            TailCount = (ushort)tails.Count,
        });
    }

    /// <summary>
    /// Removes the tail at <paramref name="tailStart"/> from the function at <paramref name="start"/>.
    /// A tail no other function uses is deleted; a shared one passes to the next referer when this
    /// function owned it. Stack points in the tail are dropped and the SP analysis flag cleared. A
    /// tail that uses stack variables, or a pre-9.0 frame, is refused.
    /// </summary>
    public void RemoveTail(ulong start, ulong tailStart)
    {
        var funcsNode = RequireFuncsNode();
        if (!TryGetFunction(start, out var function))
            throw new InvalidOperationException($"no function starts at 0x{start:X}");
        var tails = GetFunctionTails(function);
        int index = tails.FindIndex(t => t.Start == tailStart);
        if (index < 0)
            throw new InvalidOperationException($"0x{tailStart:X} is not a tail of 0x{start:X}");
        var tail = tails[index];
        CheckFrameOfRemovedRange(function, tail.Start, tail.End);
        var remaining = Array.FindAll(GetReferers(tail), r => r != start);
        if (remaining.Length == 0)
        {
            funcsNode.DeleteSupval(tailStart);
            store.GetNode(tailStart + netDelta).DeleteSupval(TailsIndex);
        }
        else
        {
            WriteReferers(funcsNode, tail, remaining, tail.Owner == start ? remaining[0] : tail.Owner);
        }
        tails.RemoveAt(index);
        WriteTailList(start, tails);
        var node = store.GetNode(start + netDelta);
        var points = ReadPoints(node, start);
        if (points.RemoveAll(p => p.Ea >= tail.Start && p.Ea < tail.End) > 0)
            WritePoints(node, start, points);
        WriteChunk(funcsNode, function with
        {
            Flags = function.Flags & ~FunctionFlags.SpReady,
            TailCount = (ushort)tails.Count,
            PointCount = (ushort)points.Count,
        });
    }

    /// <summary>Makes <paramref name="owner"/>, which must already use the tail, its owner.</summary>
    public void SetTailOwner(ulong tailStart, ulong owner)
    {
        var funcsNode = RequireFuncsNode();
        if (!funcsNode.TryGetSupval(tailStart, out var value) || !TryParse(value, store.WordSize, out var tail) || !tail.IsTail)
            throw new InvalidOperationException($"no tail starts at 0x{tailStart:X}");
        var referers = GetReferers(tail);
        if (Array.IndexOf(referers, owner) < 0)
            throw new InvalidOperationException($"0x{owner:X} does not use the tail at 0x{tailStart:X}");
        WriteReferers(funcsNode, tail, referers, owner);
    }

    private Netnode RequireFuncsNode()
    {
        var node = funcs;
        if (node.IsDefault)
            throw new InvalidOperationException("the database has no '$ funcs' node");
        return node;
    }

    // BADNODE without the node tag byte: the frame of a function that has none.
    private ulong NoFrame => store.WordMask >> 8;

    private ulong OwnFrame(ulong start) => start | 1UL << (store.WordSize * 8 - 8);

    private void WriteChunk(Netnode funcsNode, in FunctionChunk chunk)
    {
        Span<byte> buffer = stackalloc byte[RecordWriter.GetMaxFunctionChunkLength(store.WordSize)];
        int length = RecordWriter.WriteFunctionChunk(chunk, store.WordSize, buffer);
        funcsNode.SetSupval(chunk.Start, buffer[..length]);
    }

    // Referers: raw words on the tail's address node, ascending; the record keeps their count in the
    // form it already uses (dw count, or dw 0 + dd count).
    private void WriteReferers(Netnode funcsNode, in FunctionChunk tail, ulong[] referers, ulong owner)
    {
        int word = store.WordSize;
        var bytes = new byte[referers.Length * word];
        for (int i = 0; i < referers.Length; i++)
        {
            if (word == 8)
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(i * word), referers[i]);
            else
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(i * word), (uint)referers[i]);
        }
        store.GetNode(tail.Start + netDelta).SetSupval(TailsIndex, bytes);
        var updated = tail.TailReferers != 0
            ? tail with { Owner = owner, TailReferers = (ushort)referers.Length }
            : tail with { Owner = owner, HasTailReferers = true, TailZeroValue = (uint)referers.Length };
        WriteChunk(funcsNode, updated);
    }

    private List<FunctionChunk> GetFunctionTails(in FunctionChunk function)
    {
        var tails = function.TailCount == 0 ? [] : GetTails(function.Start);
        if (tails.Count != function.TailCount)
            throw new InvalidOperationException($"0x{function.Start:X} records {function.TailCount} tails, {tails.Count} found");
        return tails;
    }

    // Function node S 0x7000: (gap from the previous tail end, size) per tail, ascending.
    private void WriteTailList(ulong start, List<FunctionChunk> tails)
    {
        var node = store.GetNode(start + netDelta);
        if (tails.Count == 0)
        {
            node.DeleteSupval(TailsIndex);
            return;
        }
        tails.Sort((a, b) => a.Start.CompareTo(b.Start));
        int word = store.WordSize;
        var buffer = new byte[tails.Count * 2 * PackedWriter.GetEaMaxLength(word)];
        var w = new PackedWriter(buffer);
        ulong previous = 0;
        foreach (var tail in tails)
        {
            w.WriteEa(tail.Start - previous, word);
            w.WriteEa(tail.End - tail.Start, word);
            previous = tail.End;
        }
        node.SetBlob(TailsIndex, NetnodeTag.Sup, w.Written);
    }

    private static bool Contains(in FunctionChunk chunk, ulong ea) => ea >= chunk.Start && ea < chunk.End;

    private readonly record struct StackPoint(ulong Ea, ulong Value);

    // S 0x1000 blob: (address delta from the previous point, the first from the start; value) as eas.
    private List<StackPoint> ReadPoints(Netnode node, ulong start)
    {
        var points = new List<StackPoint>();
        if (!node.TryGetSupval(PointsIndex, out _))
            return points;
        byte[] blob = node.GetBlob(PointsIndex, NetnodeTag.Sup);
        int word = store.WordSize;
        var r = new PackedReader(blob);
        ulong ea = start;
        while (!r.IsAtEnd)
        {
            ea = (ea + r.ReadEa(word)) & store.WordMask;
            points.Add(new StackPoint(ea, r.ReadEa(word)));
        }
        return points;
    }

    private void WritePoints(Netnode node, ulong start, List<StackPoint> points)
    {
        if (points.Count == 0)
        {
            node.DeleteBlob(PointsIndex, NetnodeTag.Sup);
            return;
        }
        int word = store.WordSize;
        var buffer = new byte[points.Count * 2 * PackedWriter.GetEaMaxLength(word)];
        var w = new PackedWriter(buffer);
        ulong previous = start;
        foreach (var point in points)
        {
            w.WriteEa((point.Ea - previous) & store.WordMask, word);
            w.WriteEa(point.Value, word);
            previous = point.Ea;
        }
        node.SetBlob(PointsIndex, NetnodeTag.Sup, w.Written);
    }

    // The range must start at an instruction (or extend the function from its end), stay in one
    // segment, end at an item boundary and overlap no chunk. IDA chunks may hold data items.
    private void CheckCodeRange(ulong start, ulong end, FunctionChunk? extendsFrom)
    {
        if (end <= start)
            throw new ArgumentException($"empty range 0x{start:X}-0x{end:X}");
        if (!getSegments().TryFind(start, out var segment) || end > segment.End)
            throw new InvalidOperationException($"0x{start:X}-0x{end:X} is not inside one segment");
        var flags = getFlags();
        ulong first = start;
        if (extendsFrom is { } function)
        {
            if (end <= function.End)
            {
                if (!flags.TryGetFlags(end, out uint at) || ByteFlags.IsTail(at))
                    throw new InvalidOperationException($"0x{end:X} is inside an item");
                return;
            }
            first = function.End;
        }
        else if (!flags.TryGetFlags(start, out uint head) || !ByteFlags.IsCode(head))
        {
            throw new InvalidOperationException($"0x{start:X} is not an instruction");
        }
        for (ulong ea = first; ea < end; ea++)
        {
            if (!flags.TryGetFlags(ea, out uint f) || (ea == first && ByteFlags.IsTail(f)))
                throw new InvalidOperationException($"0x{ea:X} has no flags or is inside an item");
        }
        if (end < segment.End && flags.TryGetFlags(end, out uint after) && ByteFlags.IsTail(after))
            throw new InvalidOperationException($"0x{end:X} is inside an item");
        // Chunk records are keyed by start and disjoint: check the chunk holding the first address
        // and any chunk starting inside the range.
        if (TryFindChunk(first, out var holder))
            throw new InvalidOperationException($"0x{first:X} is inside the chunk at 0x{holder.Start:X}");
        if (funcs.TryGetNextIndex(NetnodeTag.Sup, first, out ulong next) && next < end)
            throw new InvalidOperationException($"0x{first:X}-0x{end:X} overlaps the chunk at 0x{next:X}");
    }

    // Frame member nodes ('$$ ^EA.member' in IDA 9, the frame structure '$ FEA' and its '$ FEA.member'
    // nodes before); throws when the frame is in neither form.
    private List<ulong> GetFrameNodes(in FunctionChunk function)
    {
        var ids = new List<ulong>();
        if (!function.HasFrameFields || function.FrameRaw == NoFrame)
            return ids;
        string ea = function.Start.ToString("X", CultureInfo.InvariantCulture);
        if (function.FrameRaw == OwnFrame(function.Start))
        {
            AddNamedNodes(ids, "$$ ^" + ea + ".");
            return ids;
        }
        ulong id = function.FrameRaw | (~(store.WordMask >> 8) & store.WordMask);
        var frame = store.GetNode(id);
        string? name = frame.GetName()?.TrimEnd('\0');
        if (name != "$ F" + ea)
            throw new InvalidOperationException($"the frame of 0x{function.Start:X} is node 0x{id:X}, not '$ F{ea}'");
        ids.Add(id);
        AddNamedNodes(ids, "$ F" + ea + ".");
        return ids;
    }

    private void AddNamedNodes(List<ulong> ids, string prefix)
    {
        byte[] key = Encoding.UTF8.GetBytes("N" + prefix);
        foreach (var record in store.Tree.EnumeratePrefix(key))
        {
            if (record.Value.Length >= store.WordSize)
                ids.Add(NetnodeKey.ReadLittleEndian(record.Value[..store.WordSize]));
        }
    }

    // Deletes the node and the reverse records of its xrefs on the other nodes.
    private void DeleteNodeWithXrefs(Netnode node)
    {
        var reverse = new List<(ulong Other, NetnodeTag Tag)>();
        foreach (var record in node.EnumerateAll())
        {
            if (!record.HasIndex)
                continue;
            NetnodeTag? opposite = record.Tag switch
            {
                NetnodeTag.CodeXrefFrom => NetnodeTag.CodeXrefTo,
                NetnodeTag.CodeXrefTo => NetnodeTag.CodeXrefFrom,
                NetnodeTag.DataXrefFrom => NetnodeTag.DataXrefTo,
                NetnodeTag.DataXrefTo => NetnodeTag.DataXrefFrom,
                _ => null,
            };
            if (opposite is { } tag)
                reverse.Add((record.Index, tag));
        }
        foreach (var (other, tag) in reverse)
            store.GetNode(other).DeleteSupval(node.Id, tag);
        node.Delete();
    }

    private static void DeleteRange(Netnode node, ulong first, ulong end)
    {
        var indexes = new List<ulong>();
        bool any = node.TryGetNextIndex(NetnodeTag.Sup, first - 1, out ulong index);
        while (any && index < end)
        {
            indexes.Add(index);
            any = node.TryGetNextIndex(NetnodeTag.Sup, index, out index);
        }
        foreach (ulong i in indexes)
            node.DeleteSupval(i);
    }

    // IDA re-analyzes the frame when removed code uses stack variables: it drops the frame members,
    // rewrites the frame udt and recomputes stack point values. Frames of databases saved before
    // IDA 9.0 are in a form IDA rewrites when it loads the database. Neither is reproduced here, so
    // an edit that would need it is refused instead of losing the frame data.
    private void CheckFrameOfRemovedRange(in FunctionChunk function, ulong start, ulong end)
    {
        if (function.FrameRaw != 0 && function.FrameRaw != NoFrame && function.FrameRaw != OwnFrame(function.Start))
            throw new InvalidOperationException($"the frame of 0x{function.Start:X} is stored in the pre-9.0 form that IDA converts at load; the edit is refused");
        if (HasStackVariables(start, end))
            throw new InvalidOperationException($"0x{start:X}-0x{end:X} uses stack variables whose frame members IDA drops and whose frame it rewrites; the edit is refused");
    }

    private bool HasStackVariables(ulong start, ulong end)
    {
        var flags = getFlags();
        for (ulong ea = start; ea < end; ea++)
        {
            if (!flags.TryGetFlags(ea, out uint f) || !ByteFlags.IsCode(f))
                continue;
            if (ByteFlags.GetOperandType(f, 0) == StackVariable || ByteFlags.GetOperandType(f, 1) == StackVariable)
                return true;
            var node = store.GetNode(ea + netDelta);
            if (!node.TryGetSupval(ExtraOperandTypesIndex, out var extra) || extra.Length != 4)
                continue;
            uint types = BinaryPrimitives.ReadUInt32LittleEndian(extra);
            for (int shift = 0; shift < 24; shift += 4)
            {
                if (((types >> shift) & 0xF) == StackVariable)
                    return true;
            }
        }
        return false;
    }

    // Stack variable operand types go back to void: ops 0 and 1 in ID1, ops 2 and up in S 37.
    private void ClearStackVariables(ulong start, ulong end)
    {
        var flags = getFlags();
        Span<byte> bytes = stackalloc byte[4];
        for (ulong ea = start; ea < end; ea++)
        {
            if (!flags.TryGetFlags(ea, out uint f) || !ByteFlags.IsCode(f))
                continue;
            uint clear = 0;
            if (ByteFlags.GetOperandType(f, 0) == StackVariable)
                clear |= 0xFu << 20;
            if (ByteFlags.GetOperandType(f, 1) == StackVariable)
                clear |= 0xFu << 24;
            if (clear != 0)
                flags.UpdateFlags(ea, clear, 0);
            var node = store.GetNode(ea + netDelta);
            if (!node.TryGetSupval(ExtraOperandTypesIndex, out var extra) || extra.Length != 4)
                continue;
            uint types = BinaryPrimitives.ReadUInt32LittleEndian(extra);
            uint updated = types;
            for (int shift = 0; shift < 24; shift += 4)
            {
                if (((updated >> shift) & 0xF) == StackVariable)
                    updated &= ~(0xFu << shift);
            }
            if (updated == types)
                continue;
            if (updated == 0)
            {
                node.DeleteSupval(ExtraOperandTypesIndex);
                continue;
            }
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, updated);
            node.SetSupval(ExtraOperandTypesIndex, bytes);
        }
    }

    private void DeleteIgnoreMicro(ulong start, ulong end)
    {
        var node = ignoreMicroLookup.Get();
        if (node.IsDefault)
            return;
        var indexes = new List<ulong>();
        bool any = node.TryGetNextIndex(IgnoreMicroTag, start - 1, out ulong index);
        while (any && index < end)
        {
            indexes.Add(index);
            any = node.TryGetNextIndex(IgnoreMicroTag, index, out index);
        }
        foreach (ulong i in indexes)
            node.DeleteSupval(i, IgnoreMicroTag);
    }

    // S 0x5000 blob: (address delta from the previous label, the first from the start; dd length; name).
    private void ClearLocalLabelFlags(Netnode node, ulong start)
    {
        if (!node.TryGetSupval(LocalLabelsIndex, out _))
            return;
        byte[] blob = node.GetBlob(LocalLabelsIndex, NetnodeTag.Sup);
        int word = store.WordSize;
        var r = new PackedReader(blob);
        ulong ea = start;
        var labels = new List<ulong>();
        while (!r.IsAtEnd)
        {
            ea = (ea + r.ReadEa(word)) & store.WordMask;
            r.Skip((int)r.ReadDd());
            labels.Add(ea);
        }
        var flags = getFlags();
        foreach (ulong label in labels)
        {
            var labelNode = store.GetNode(label + netDelta);
            if (!labelNode.TryGetAltval(AflagsIndex, out ulong aflags) || (aflags & LocalNameFlag) == 0)
                continue;
            labelNode.SetAltval(AflagsIndex, aflags & ~LocalNameFlag);
            // Without a global name the address loses FF_NAME and gets a dummy name if it has xrefs.
            if (labelNode.TryGetName(out _) || !flags.TryGetFlags(label, out uint f))
                continue;
            flags.UpdateFlags(label, ByteFlags.HasName, (f & ByteFlags.HasXrefs) != 0 ? ByteFlags.HasDummyName : 0);
        }
    }

    private void UpdateCommentFlag(ulong ea, Netnode node)
    {
        bool any = node.TryGetSupval(0, out _) || node.TryGetSupval(RepeatableCommentIndex, out _);
        getFlags().UpdateFlags(ea, ByteFlags.HasComment, any ? ByteFlags.HasComment : 0);
    }

    // '$ vmm functions' f: 01, size (ea), then fields kept as stored.
    private void UpdateVmmSize(ulong start, ulong size)
    {
        var node = vmmLookup.Get();
        var tag = (NetnodeTag)'f';
        if (node.IsDefault || !node.TryGetSupval(start, out var value, tag))
            return;
        int word = store.WordSize;
        var r = new PackedReader(value);
        uint version = r.ReadDd();
        r.ReadEa(word);
        var rest = value[r.Position..];
        var buffer = new byte[PackedWriter.MaxDdLength + PackedWriter.GetEaMaxLength(word) + rest.Length];
        var w = new PackedWriter(buffer);
        w.WriteDd(version);
        w.WriteEa(size, word);
        w.WriteBytes(rest);
        node.SetSupval(start, w.Written, tag);
    }

    private FunctionOrder? LoadOrder()
    {
        var node = funcordsLookup.Get();
        if (node.IsDefault)
            return null;
        return FunctionOrder.TryLoad(node, store.WordSize, out var order)
            ? order
            : throw new InvalidOperationException("'$ funcords' is not a sorted address list");
    }

    private FolderTree? LoadTree()
    {
        var node = treeLookup.Get();
        if (node.IsDefault)
            return null;
        if (!FolderTree.TryLoad(node, treeEdits, out var tree))
            throw new InvalidOperationException("'$ dirtree/funcs' is in a folder format this library does not update");
        return tree;
    }
}

/// <summary>'$ funcords': A 0 = count, S blob from 0 = function starts as ascending ea deltas.</summary>
internal sealed class FunctionOrder
{
    private readonly Netnode node;
    private readonly int word;
    private readonly List<ulong> starts;

    private FunctionOrder(Netnode node, int word, List<ulong> starts)
    {
        this.node = node;
        this.word = word;
        this.starts = starts;
    }

    public IReadOnlyList<ulong> Starts => starts;

    public static bool TryLoad(Netnode node, int word, out FunctionOrder order)
    {
        order = null!;
        ulong count = node.GetAltval(0);
        var starts = new List<ulong>();
        try
        {
            var r = new PackedReader(node.GetBlob(0, NetnodeTag.Sup));
            ulong ea = 0;
            while (!r.IsAtEnd)
            {
                ulong delta = r.ReadEa(word);
                if (starts.Count > 0 && delta == 0)
                    return false;
                ea += delta;
                starts.Add(ea);
            }
        }
        catch (InvalidDataException)
        {
            return false;
        }
        if ((ulong)starts.Count != count)
            return false;
        order = new FunctionOrder(node, word, starts);
        return true;
    }

    public void Insert(ulong start)
    {
        int i = starts.BinarySearch(start);
        if (i >= 0)
            return;
        starts.Insert(~i, start);
        Save();
    }

    public void Remove(ulong start)
    {
        int i = starts.BinarySearch(start);
        if (i < 0)
            return;
        starts.RemoveAt(i);
        Save();
    }

    private void Save()
    {
        var buffer = new byte[starts.Count * PackedWriter.GetEaMaxLength(word)];
        var w = new PackedWriter(buffer);
        ulong previous = 0;
        foreach (ulong ea in starts)
        {
            w.WriteEa(ea - previous, word);
            previous = ea;
        }
        node.SetBlob(0, NetnodeTag.Sup, w.Written);
        node.SetAltval(0, (ulong)starts.Count);
    }
}
