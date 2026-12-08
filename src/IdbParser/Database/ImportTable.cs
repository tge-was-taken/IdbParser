using System.Text;
using IdbParser.Netnodes;

namespace IdbParser.Database;

public readonly ref struct ImportModule(int index, ReadOnlySpan<byte> name, ulong node)
{
    public int Index { get; } = index;
    public ReadOnlySpan<byte> Name { get; } = name;

    /// <summary>Netnode that lists the module's imports.</summary>
    public ulong Node { get; } = node;

    public string GetName() => Encoding.UTF8.GetString(Name);
}

/// <summary>Imported item: by name (Ordinal 0) or by ordinal (Name empty).</summary>
public readonly ref struct ImportItem(ulong address, ulong ordinal, ReadOnlySpan<byte> name)
{
    public ulong Address { get; } = address;
    public ulong Ordinal { get; } = ordinal;
    public ReadOnlySpan<byte> Name { get; } = name;

    public string GetName() => Encoding.UTF8.GetString(Name);
}

/// <summary>
/// '$ imports': S i = module name, A i = module node. A module node has S address = name for
/// imports by name and A ordinal = address for imports by ordinal.
/// </summary>
public sealed class ImportTable
{
    private readonly NetnodeStore store;
    private readonly NamedNode nodeLookup;

    internal ImportTable(NetnodeStore store)
    {
        this.store = store;
        nodeLookup = new NamedNode(store, "$ imports");
    }

    private Netnode node => nodeLookup.Get();

    public bool IsPresent => !node.IsDefault;

    /// <summary>Module count as stored in A -1; null when absent.</summary>
    public ulong? StoredCount => !node.IsDefault && node.TryGetAltval(store.WordMask, out ulong count) ? count : null;

    public ImportModuleEnumerator GetEnumerator() =>
        node.IsDefault ? default : new ImportModuleEnumerator(node, node.EnumerateTag(NetnodeTag.Sup));

    public ImportItemEnumerator EnumerateItems(ulong moduleNode) => new(store.GetNode(moduleNode).EnumerateAll());
}

public ref struct ImportModuleEnumerator
{
    private readonly Netnode node;
    private NetnodeEnumerator inner;
    private readonly bool active;

    internal ImportModuleEnumerator(Netnode node, NetnodeEnumerator inner)
    {
        this.node = node;
        this.inner = inner;
        active = true;
    }

    public readonly ImportModuleEnumerator GetEnumerator() => this;

    public ImportModule Current { get; private set; }

    public bool MoveNext()
    {
        if (!active)
            return false;
        while (inner.MoveNext())
        {
            var record = inner.Current;
            if (!record.HasIndex)
                continue;
            ulong index = record.Index;
            ulong moduleNode = node.GetAltval(index);
            Current = new ImportModule((int)index, CommentTable.TrimText(record.Value), moduleNode);
            return true;
        }
        return false;
    }

    public void Dispose() => inner.Dispose();
}

public ref struct ImportItemEnumerator
{
    private NetnodeEnumerator inner;

    internal ImportItemEnumerator(NetnodeEnumerator inner) => this.inner = inner;

    public readonly ImportItemEnumerator GetEnumerator() => this;

    public ImportItem Current { get; private set; }

    public bool MoveNext()
    {
        while (inner.MoveNext())
        {
            var record = inner.Current;
            if (!record.HasIndex)
                continue;
            if (record.Tag == NetnodeTag.Sup)
            {
                Current = new ImportItem(record.Index, 0, CommentTable.TrimText(record.Value));
                return true;
            }
            if (record.Tag == NetnodeTag.Alt)
            {
                Current = new ImportItem(NetnodeKey.ReadLittleEndian(record.Value), record.Index, default);
                return true;
            }
        }
        return false;
    }

    public void Dispose() => inner.Dispose();
}
