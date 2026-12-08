using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace IdbParser.Id0;

public enum PageKind : byte
{
    /// <summary>Page 0: tree header.</summary>
    Header,
    Index,
    Leaf,

    /// <summary>The page named by <see cref="BTree.FirstFreePage"/>: it lists the free pages.</summary>
    FreeDirectory,
    Free,
}

public readonly record struct PageInfo(uint Number, PageKind Kind);

/// <summary>
/// Every page of the ID0 section in page order with its kind (spec: ID0 B-tree, Free pages).
/// Kinds come from page contents and the free-page directory; nothing is allocated.
/// </summary>
public ref struct PageEnumerator
{
    private readonly BTree tree;
    private readonly ReadOnlySpan<uint> freePages;
    private uint next;

    internal PageEnumerator(BTree tree, ReadOnlySpan<uint> freePages, uint first = 0)
    {
        this.tree = tree;
        this.freePages = freePages;
        next = first;
    }

    public PageInfo Current { get; private set; }

    public readonly PageEnumerator GetEnumerator() => this;

    public bool MoveNext()
    {
        if (next >= tree.SectionPageCount)
            return false;
        uint number = next++;
        Current = new PageInfo(number, GetKind(number));
        return true;
    }

    private readonly PageKind GetKind(uint number)
    {
        if (number == 0)
            return PageKind.Header;
        if (number == tree.FirstFreePage && tree.Format.HasFreeDirectory)
            return PageKind.FreeDirectory;
        // Directory entries are little-endian u32 page numbers.
        uint stored = BitConverter.IsLittleEndian ? number : BinaryPrimitives.ReverseEndianness(number);
        if (freePages.Contains(stored))
            return PageKind.Free;
        return tree.EnterPage(number).IsLeaf ? PageKind.Leaf : PageKind.Index;
    }

    internal static ReadOnlySpan<uint> GetFreePageList(ReadOnlySpan<byte> directory)
    {
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(directory);
        if (count > (uint)(directory.Length - 8) / sizeof(uint))
            throw new InvalidDataException($"ID0 free-page directory count {count} exceeds the page");
        return MemoryMarshal.Cast<byte, uint>(directory.Slice(8, (int)count * sizeof(uint)));
    }
}
