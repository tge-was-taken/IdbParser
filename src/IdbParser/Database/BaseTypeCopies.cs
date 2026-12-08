using IdbParser.Til;

namespace IdbParser.Database;

/// <summary>
/// Types a local type edit copies from the base TILs (spec: Local type edits, copies from a base TIL):
/// ordinals in depth-first preorder, the TIL bucket order and the order of their tid nodes.
/// </summary>
internal sealed class BaseTypeCopies
{
    internal sealed class Copy(string name, uint ordinal, TilType type, byte[] comment)
    {
        public string Name { get; } = name;
        public uint Ordinal { get; } = ordinal;

        /// <summary>The type as the base TIL has it, references by name.</summary>
        public TilType Type { get; } = type;

        public byte[] Comment { get; } = comment;

        /// <summary>Copies first reached from this one, in type string order.</summary>
        public List<Copy> Children { get; } = [];

        /// <summary>Copies this type names (not itself) and whether each is reached by value.</summary>
        public List<(Copy Copy, bool ByValue)> Dependencies { get; } = [];

        public bool HasNodes { get; set; }
    }

    private readonly TilFile til;
    private readonly IReadOnlyList<TilFile> bases;
    private readonly string editedName;
    private uint nextOrdinal;

    private BaseTypeCopies(TilFile til, IReadOnlyList<TilFile> bases, string editedName, uint firstOrdinal)
    {
        this.til = til;
        this.bases = bases;
        this.editedName = editedName;
        nextOrdinal = firstOrdinal;
    }

    public Dictionary<string, Copy> ByName { get; } = [];

    /// <summary>Copies in ordinal order.</summary>
    public List<Copy> All { get; } = [];

    public List<Copy> Roots { get; } = [];

    public uint NextOrdinal => nextOrdinal;

    /// <summary>
    /// Plans the copies for an edited type: the base types its tid xrefs name (typedef target, member types
    /// with arrays stripped), each with every type it names in turn. Null when nothing is copied.
    /// </summary>
    public static BaseTypeCopies? Plan(TilFile til, IReadOnlyList<TilFile> bases, string editedName, TilType edited, uint firstOrdinal)
    {
        var copies = new BaseTypeCopies(til, bases, editedName, firstOrdinal);
        if (edited is UdtType udt)
        {
            foreach (var member in udt.Members)
                copies.AddRoot(member.Type);
        }
        else
        {
            copies.AddRoot(edited);
        }
        if (copies.All.Count == 0)
            return null;
        foreach (var copy in copies.All)
            copies.AddDependencies(copy);
        return copies;
    }

    /// <summary>Ordinal of a name that is a local type once the edit is done (0 when it stays by name).</summary>
    public uint GetOrdinal(string name, uint editedOrdinal)
    {
        if (ByName.TryGetValue(name, out var copy))
            return copy.Ordinal;
        if (name == editedName)
            return editedOrdinal;
        int index = til.Types.IndexOf(name);
        return index < 0 ? 0 : (uint)til.Types[index].Ordinal;
    }

    /// <summary>
    /// Bucket order: a copy follows the copies it reaches first, unless it is early (stored before them).
    /// <paramref name="deferred"/> gets the copies after an early root, which IDA stores later.
    /// </summary>
    public List<Copy> GetStoreOrder(List<Copy> deferred)
    {
        var order = new List<Copy>();
        foreach (var root in Roots)
        {
            if (!IsEarly(root))
            {
                AddInStoreOrder(root, order);
                continue;
            }
            order.Add(root);
            foreach (var child in root.Children)
                AddInStoreOrder(child, deferred);
        }
        return order;
    }

    private static void AddInStoreOrder(Copy copy, List<Copy> order)
    {
        bool early = IsEarly(copy);
        if (early)
            order.Add(copy);
        foreach (var child in copy.Children)
            AddInStoreOrder(child, order);
        if (!early)
            order.Add(copy);
    }

    // Early: a dependency reached by value (or through a pointer to a function) is a struct, union or
    // function that is copied and names another copied type.
    private static bool IsEarly(Copy copy)
    {
        foreach (var (dependency, byValue) in copy.Dependencies)
        {
            if (byValue && dependency.Type is UdtType or FunctionType && dependency.Dependencies.Count > 0)
                return true;
        }
        return false;
    }

    private void AddRoot(TilType type)
    {
        while (type is ArrayType array)
            type = array.Element;
        if (type is ReferenceType { Name: { } name, IsTypeStringPayload: false } && !ByName.ContainsKey(name) && Visit(name) is { } copy)
            Roots.Add(copy);
    }

    // Plans a copy of a base type not yet local; returns the planned copy, or null when the name is local
    // or in no base TIL.
    private Copy? Visit(string name)
    {
        if (ByName.TryGetValue(name, out var planned))
            return planned;
        if (name == editedName || til.Types.IndexOf(name) >= 0 || !TryFindBase(name, out var owner, out int index))
            return null;
        var entry = owner.Types[index];
        var copy = new Copy(name, nextOrdinal++, owner.GetType(index), entry.Comment.ToArray());
        ByName.Add(name, copy);
        All.Add(copy);
        var names = new List<(string, bool)>();
        GetNames(copy.Type, byValue: true, names);
        foreach (var (next, _) in names)
        {
            bool isNew = !ByName.ContainsKey(next);
            if (Visit(next) is { } child && isNew)
                copy.Children.Add(child);
        }
        return copy;
    }

    private void AddDependencies(Copy copy)
    {
        var names = new List<(string, bool)>();
        GetNames(copy.Type, byValue: true, names);
        foreach (var (name, byValue) in names)
        {
            if (ByName.TryGetValue(name, out var dependency) && dependency != copy)
                copy.Dependencies.Add((dependency, byValue || dependency.Type is FunctionType));
        }
    }

    private bool TryFindBase(string name, out TilFile owner, out int index)
    {
        foreach (var baseTil in bases)
        {
            if (baseTil.TryFindType(name, out owner, out index))
                return true;
        }
        owner = til;
        index = -1;
        return false;
    }

    // Names in type string order: pointer targets, array elements, members, return and argument types.
    private static void GetNames(TilType type, bool byValue, List<(string, bool)> names)
    {
        switch (type)
        {
            case ReferenceType { IsTypeStringPayload: true }:
                break;
            case ReferenceType { Name: { } name }:
                names.Add((name, byValue));
                break;
            case ReferenceType:
                throw new NotSupportedException("a base TIL type refers to a type by ordinal; copying it is not supported");
            case PointerType pointer:
                if (pointer.Closure is not null)
                    GetNames(pointer.Closure, false, names);
                GetNames(pointer.Target, false, names);
                if (pointer.ShiftedParent is not null)
                    GetNames(pointer.ShiftedParent, false, names);
                break;
            case ArrayType array:
                GetNames(array.Element, byValue, names);
                break;
            case UdtType udt:
                foreach (var member in udt.Members)
                    GetNames(member.Type, byValue, names);
                break;
            case FunctionType function:
                GetNames(function.ReturnType, byValue, names);
                foreach (var arg in function.Args)
                    GetNames(arg.Type, byValue, names);
                break;
        }
    }
}
