using System.Text;
using IdbParser.Id0;
using IdbParser.Netnodes;

namespace IdbParser.Database;

public enum CommentKind : byte
{
    Regular,
    Repeatable,
    Anterior,
    Posterior,
}

/// <summary>Comments on address nodes: S 0 regular, S 1 repeatable, S 1000+n anterior, S 2000+n posterior lines.</summary>
public sealed class CommentTable
{
    internal const ulong RegularIndex = 0;
    internal const ulong RepeatableIndex = 1;
    internal const ulong AnteriorIndex = 1000;
    internal const ulong PosteriorIndex = 2000;
    internal const ulong LineLimit = 1000;

    private readonly NetnodeStore store;
    private readonly ulong netDelta;
    private readonly Encoding encoding;
    private readonly Func<FlagTable> getFlags;

    internal CommentTable(NetnodeStore store, ulong netDelta, Encoding encoding, Func<FlagTable> getFlags)
    {
        this.store = store;
        this.netDelta = netDelta;
        this.encoding = encoding;
        this.getFlags = getFlags;
    }

    public bool TryGetComment(ulong ea, bool repeatable, out ReadOnlySpan<byte> text)
    {
        bool found = store.GetNode(ea + netDelta).TryGetSupval(repeatable ? RepeatableIndex : RegularIndex, out text);
        text = found ? TrimText(text) : default;
        return found;
    }

    public string? GetComment(ulong ea, bool repeatable) =>
        TryGetComment(ea, repeatable, out var text) ? encoding.GetString(text) : null;

    /// <summary>Anterior (before) or posterior (after) extra lines, in order, up to the first gap.</summary>
    public string[] GetExtraLines(ulong ea, bool posterior)
    {
        var node = store.GetNode(ea + netDelta);
        ulong first = posterior ? PosteriorIndex : AnteriorIndex;
        var lines = new List<string>();
        for (ulong i = 0; i < LineLimit; i++)
        {
            if (!node.TryGetSupval(first + i, out var line))
                break;
            lines.Add(encoding.GetString(TrimText(line)));
        }
        return [.. lines];
    }

    /// <summary>
    /// Sets the regular or repeatable comment of <paramref name="ea"/>; null or empty deletes it.
    /// Keeps FF_COMM in the flags set exactly when one of the two exists. Text is stored
    /// NUL-terminated in the database encoding, at most 1023 bytes.
    /// </summary>
    public void SetComment(ulong ea, string? text, bool repeatable)
    {
        var flags = GetFlagsAt(ea);
        var node = store.GetNode(ea + netDelta);
        ulong index = repeatable ? RepeatableIndex : RegularIndex;
        if (string.IsNullOrEmpty(text))
            node.DeleteSupval(index);
        else
            node.SetSupval(index, EncodeText(text, encoding));
        bool any = node.TryGetSupval(RegularIndex, out _) || node.TryGetSupval(RepeatableIndex, out _);
        flags.UpdateFlags(ea, ByteFlags.HasComment, any ? ByteFlags.HasComment : 0);
    }

    /// <summary>
    /// Replaces the anterior or posterior lines of <paramref name="ea"/> with <paramref name="lines"/>
    /// (empty deletes them). Keeps FF_LINE set exactly when the address has extra lines.
    /// </summary>
    public void SetExtraLines(ulong ea, bool posterior, ReadOnlySpan<string> lines)
    {
        if ((ulong)lines.Length > LineLimit)
            throw new ArgumentException($"more than {LineLimit} lines", nameof(lines));
        var encoded = new byte[lines.Length][];
        for (int i = 0; i < lines.Length; i++)
            encoded[i] = EncodeText(lines[i], encoding);
        var flags = GetFlagsAt(ea);
        var node = store.GetNode(ea + netDelta);
        ulong first = posterior ? PosteriorIndex : AnteriorIndex;
        DeleteLines(node, first);
        for (int i = 0; i < encoded.Length; i++)
            node.SetSupval(first + (ulong)i, encoded[i]);
        bool any = HasLines(node, AnteriorIndex) || HasLines(node, PosteriorIndex);
        flags.UpdateFlags(ea, ByteFlags.HasExtraLines, any ? ByteFlags.HasExtraLines : 0);
    }

    /// <summary>Text + NUL in <paramref name="encoding"/>; throws past the 1024-byte supval limit.</summary>
    internal static byte[] EncodeText(string text, Encoding encoding)
    {
        int length = encoding.GetByteCount(text);
        if (length + 1 > Id0Overlay.MaxValueLength)
            throw new ArgumentException($"text is {length} bytes, the limit is {Id0Overlay.MaxValueLength - 1}", nameof(text));
        var bytes = new byte[length + 1];
        encoding.GetBytes(text, bytes);
        if (Array.IndexOf(bytes, (byte)0, 0, length) >= 0)
            throw new ArgumentException("text has a NUL character", nameof(text));
        return bytes;
    }

    private FlagTable GetFlagsAt(ulong ea)
    {
        var flags = getFlags();
        if (!flags.HasStoredFlags(ea))
            throw new InvalidOperationException($"no flags stored at 0x{ea:X}");
        return flags;
    }

    private static bool HasLines(Netnode node, ulong first) =>
        node.TryGetNextIndex(NetnodeTag.Sup, first - 1, out ulong index) && index < first + LineLimit;

    private static void DeleteLines(Netnode node, ulong first)
    {
        while (node.TryGetNextIndex(NetnodeTag.Sup, first - 1, out ulong index) && index < first + LineLimit)
            node.DeleteSupval(index);
    }

    /// <summary>Every comment and extra line on address nodes, in address order. One pass over the tree.</summary>
    public CommentEnumerator GetEnumerator() => new(store, netDelta, encoding, 0);

    /// <summary>Comments and extra lines from address <paramref name="first"/> on, in address order.</summary>
    public CommentEnumerator EnumerateFrom(ulong first) => new(store, netDelta, encoding, first);

    internal static ReadOnlySpan<byte> TrimText(ReadOnlySpan<byte> bytes)
    {
        int end = bytes.IndexOf((byte)0);
        return end >= 0 ? bytes[..end] : bytes;
    }
}

public readonly ref struct CommentRecord(ulong address, CommentKind kind, int line, ReadOnlySpan<byte> text, Encoding encoding)
{
    public ulong Address { get; } = address;
    public CommentKind Kind { get; } = kind;

    /// <summary>Line number for anterior and posterior lines, else 0.</summary>
    public int Line { get; } = line;

    public ReadOnlySpan<byte> Text { get; } = text;

    public string GetText() => encoding.GetString(Text);
}

/// <summary>Walks the address node range once and yields S 0, S 1 and extra line records.</summary>
public ref struct CommentEnumerator
{
    private readonly NetnodeStore? store;
    private readonly ulong netDelta;
    private readonly Encoding? encoding;
    private readonly ulong first;
    private BTreeCursor? cursor;
    private bool started;
    private ulong address;
    private CommentKind kind;
    private int line;

    internal CommentEnumerator(NetnodeStore store, ulong netDelta, Encoding encoding, ulong first)
    {
        this.store = store;
        this.netDelta = netDelta;
        this.encoding = encoding;
        this.first = first;
    }

    public readonly CommentEnumerator GetEnumerator() => this;

    public readonly CommentRecord Current => new(address, kind, line, CommentTable.TrimText(cursor!.Value), encoding!);

    public bool MoveNext()
    {
        if (store is null)
            return false;
        int word = store.WordSize;
        bool valid;
        if (!started)
        {
            started = true;
            cursor = store.Tree.RentCursor();
            Span<byte> start = stackalloc byte[9];
            valid = cursor.Seek(start[..NetnodeKey.WriteNode(start, first == 0 ? 0 : first + netDelta, word)]);
        }
        else
        {
            if (cursor is null)
                return false;
            valid = cursor.MoveNext();
        }
        while (valid)
        {
            var key = cursor.Key;
            if (!NetnodeKey.TryParse(key, word, out ulong node, out var tag, out var rest) || node >= store.InternalNodeBase)
                break;
            if (tag != NetnodeTag.Sup)
            {
                // Skip to the 'S' records of this node, or to the next node.
                valid = tag < NetnodeTag.Sup ? SeekTag(node, NetnodeTag.Sup, word) : SeekNode(node + 1, word);
                continue;
            }
            if (rest.Length == word)
            {
                ulong index = NetnodeKey.ReadWord(rest, word);
                if (Classify(index))
                {
                    address = node - netDelta;
                    return true;
                }
                if (index > CommentTable.PosteriorIndex + CommentTable.LineLimit)
                {
                    valid = SeekNode(node + 1, word);
                    continue;
                }
            }
            valid = cursor.MoveNext();
        }
        Dispose();
        return false;
    }

    public void Dispose()
    {
        if (cursor is null)
            return;
        store!.Tree.ReturnCursor(cursor);
        cursor = null;
    }

    private bool Classify(ulong index)
    {
        line = 0;
        switch (index)
        {
            case CommentTable.RegularIndex:
                kind = CommentKind.Regular;
                return true;
            case CommentTable.RepeatableIndex:
                kind = CommentKind.Repeatable;
                return true;
            case >= CommentTable.AnteriorIndex and < CommentTable.AnteriorIndex + CommentTable.LineLimit:
                kind = CommentKind.Anterior;
                line = (int)(index - CommentTable.AnteriorIndex);
                return true;
            case >= CommentTable.PosteriorIndex and < CommentTable.PosteriorIndex + CommentTable.LineLimit:
                kind = CommentKind.Posterior;
                line = (int)(index - CommentTable.PosteriorIndex);
                return true;
            default:
                return false;
        }
    }

    private readonly bool SeekNode(ulong node, int word)
    {
        Span<byte> key = stackalloc byte[9];
        return cursor!.Seek(key[..NetnodeKey.WriteNode(key, node, word)]);
    }

    private readonly bool SeekTag(ulong node, NetnodeTag tag, int word)
    {
        Span<byte> key = stackalloc byte[NetnodeKey.MaxArrayKeyLength];
        int length = NetnodeKey.WriteTag(key, node, tag, word);
        return cursor!.Seek(key[..length]);
    }
}
