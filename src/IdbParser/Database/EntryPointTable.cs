using System.Text;
using IdbParser.Netnodes;

namespace IdbParser.Database;

/// <summary>
/// Entry point: <see cref="Ordinal"/> is the export ordinal, or the address when the entry has
/// none. Name and forwarder are UTF-8 bytes, empty when absent.
/// </summary>
public readonly ref struct EntryPoint(ulong ordinal, ulong address, ReadOnlySpan<byte> name, ReadOnlySpan<byte> forwarder)
{
    public ulong Ordinal { get; } = ordinal;
    public ulong Address { get; } = address;
    public ReadOnlySpan<byte> Name { get; } = name;
    public ReadOnlySpan<byte> Forwarder { get; } = forwarder;

    public string GetName() => Encoding.UTF8.GetString(Name);

    public string? GetForwarder() => Forwarder.IsEmpty ? null : Encoding.UTF8.GetString(Forwarder);
}

/// <summary>
/// '$ entry points': per key (ordinal or address), A = address + 1, S = name, F = forwarder.
/// A -1 holds the entry count.
/// </summary>
public sealed class EntryPointTable
{
    internal const NetnodeTag ForwarderTag = (NetnodeTag)'F';

    private readonly Netnode node;
    private readonly ulong countIndex;

    internal EntryPointTable(NetnodeStore store)
    {
        store.TryGetNode("$ entry points", out node);
        countIndex = store.WordMask;
    }

    public bool IsPresent => !node.IsDefault;

    public EntryPointEnumerator GetEnumerator() =>
        node.IsDefault ? default : new EntryPointEnumerator(node, node.EnumerateTag(NetnodeTag.Alt), countIndex);
}

public ref struct EntryPointEnumerator
{
    private readonly Netnode node;
    private NetnodeEnumerator inner;
    private readonly ulong countIndex;
    private readonly bool active;

    internal EntryPointEnumerator(Netnode node, NetnodeEnumerator inner, ulong countIndex)
    {
        this.node = node;
        this.inner = inner;
        this.countIndex = countIndex;
        active = true;
    }

    public readonly EntryPointEnumerator GetEnumerator() => this;

    public EntryPoint Current { get; private set; }

    public bool MoveNext()
    {
        if (!active)
            return false;
        while (inner.MoveNext())
        {
            var record = inner.Current;
            if (!record.HasIndex || record.Index == countIndex)
                continue;
            ulong key = record.Index;
            ulong address = NetnodeKey.ReadLittleEndian(record.Value) - 1;
            var name = node.TryGetSupval(key, out var n) ? CommentTable.TrimText(n) : default;
            var forwarder = node.TryGetSupval(key, out var f, EntryPointTable.ForwarderTag) ? CommentTable.TrimText(f) : default;
            Current = new EntryPoint(key, address, name, forwarder);
            return true;
        }
        return false;
    }

    public void Dispose() => inner.Dispose();
}
