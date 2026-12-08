namespace IdbParser.Netnodes;

/// <summary>A node found by name; the lookup is repeated after ID0 edits.</summary>
internal sealed class NamedNode(NetnodeStore store, string name)
{
    private sealed record Lookup(Netnode Node, int Version);

    private Lookup? last;

    public Netnode Get()
    {
        int version = store.ChangeVersion;
        var current = Volatile.Read(ref last);
        if (current is not null && current.Version == version)
            return current.Node;
        store.TryGetNode(name, out var node);
        Volatile.Write(ref last, new Lookup(node, version));
        return node;
    }
}
