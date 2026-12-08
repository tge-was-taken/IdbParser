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

    internal CommentTable(NetnodeStore store, ulong netDelta, Encoding encoding)
    {
        this.store = store;
        this.netDelta = netDelta;
        this.encoding = encoding;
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

    /// <summary>Every comment and extra line on address nodes, in address order. One pass over the tree.</summary>
    public CommentEnumerator GetEnumerator() => new(store, netDelta, encoding);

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
    private BTreeCursor? cursor;
    private bool started;
    private ulong address;
    private CommentKind kind;
    private int line;

    internal CommentEnumerator(NetnodeStore store, ulong netDelta, Encoding encoding)
    {
        this.store = store;
        this.netDelta = netDelta;
        this.encoding = encoding;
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
            valid = cursor.Seek(start[..NetnodeKey.WriteNode(start, 0, word)]);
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
