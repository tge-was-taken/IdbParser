using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using IdbParser.Netnodes;
using IdbParser.Til;

namespace IdbParser.Database;

/// <summary>
/// Local type edits (spec: Local type edits): add, replace, rename, delete and alias types. The TIL
/// section is rebuilt in memory after each edit; the tid nodes (`$$ name`), their member xrefs and
/// `$ dirtree/tinfos` are updated in ID0 as IDA does.
/// </summary>
public sealed class LocalTypeTable
{
    private const string FolderNode = "$ dirtree/tinfos";
    private readonly FolderTreeEdits folderEdits = new();
    private const uint EntryFlags = 0x7FFFFFFF;
    private const uint WideEntryFlags = 0xFFFFFFFF;
    private const int HeaderFlagsOffset = 10;
    private const byte TypedefByte = 0x3D;
    private const uint WideOrdinalFormat = 0x12;

    // Xref type IDA stores between a member's tid and the tid of its named type.
    private static readonly byte[] MemberXrefType = [3];

    private readonly NetnodeStore store;
    private readonly Func<TilFile?> getStored;
    private readonly Func<IReadOnlyList<TilFile>?> getBaseTils;
    private readonly Func<RegisterNames?> getRegisters;
    private TilFile? current;

    // Names a declaration batch adds later; references to them stay by name until then.
    private HashSet<string>? pendingNames;

    // Copies of the edit in progress, whose tid nodes are created when an xref first names them.
    private BaseTypeCopies? copies;

    // Copies IDA stores after later edits (after an early root copy), until an edit copies types again.
    private readonly HashSet<ulong> deferredOrdinals = [];

    internal LocalTypeTable(NetnodeStore store, Func<TilFile?> getStored, Func<IReadOnlyList<TilFile>?> getBaseTils, Func<RegisterNames?>? getRegisters = null)
    {
        this.store = store;
        this.getStored = getStored;
        this.getBaseTils = getBaseTils;
        this.getRegisters = getRegisters ?? (() => null);
    }

    /// <summary>The edited TIL, or null before the first edit.</summary>
    internal TilFile? Current => current;

    internal bool HasEdits => current is not null;

    /// <summary>Ordinal of the local type named <paramref name="name"/> (aliases are not names), or 0.</summary>
    public uint GetOrdinal(string name) => GetOrdinal(GetTil(), name);

    // IDA stores a by-name reference to a local type by ordinal; other names stay by name. Whether IDA
    // copies such a type from a base TIL needs those TILs, so without them only the type's own name may be new.
    private uint ResolveReference(TilFile til, string target, string name)
    {
        uint ordinal = GetOrdinal(til, target);
        if (ordinal == 0 && target != name && getBaseTils() is null && pendingNames?.Contains(target) != true)
            throw new NotSupportedException($"local type {name} names {target}, which is not a local type; IDA would look it up in the base TILs, which were not given");
        return ordinal;
    }

    private static uint GetOrdinal(TilFile til, string name)
    {
        int index = til.Types.IndexOf(name);
        return index < 0 ? 0 : (uint)til.Types[index].Ordinal;
    }

    /// <summary>Adds a type at the next ordinal and returns that ordinal.</summary>
    public uint Add(string name, TilType type, string? comment = null)
    {
        var til = GetTil();
        byte[] nameBytes = GetNameBytes(name);
        CheckNewName(til, nameBytes);
        uint ordinal = til.NextOrdinal;
        var encoded = TypeEncoder.Encode(type, target => ResolveReference(til, target, name));
        var planned = PlanCopies(til, name, type, ordinal + 1);
        var typeEdit = new BucketEdit();
        typeEdit.Appends.Add(EncodeEntry(nameBytes, ordinal, encoded, comment));
        var symbolEdit = new BucketEdit();
        if (type is EnumType enumType)
            AddEnumSymbols(til, symbolEdit, nameBytes, enumType, null);
        AddCopies(til, planned, ordinal, typeEdit, symbolEdit);
        Rebuild(til, typeEdit, symbolEdit, planned?.NextOrdinal ?? ordinal + 1, null);

        copies = planned;
        try
        {
            CreateTypeNodes(nameBytes, type);
        }
        finally
        {
            copies = null;
        }
        UpdateFolders(tree =>
        {
            tree.AddToRoot(ordinal);
            AddCopiesToRoot(tree, planned);
        });
        return ordinal;
    }

    /// <summary>
    /// Parses C declarations (see <see cref="DeclarationParser"/>) and adds every type they declare, in
    /// order; returns the new ordinals. The text is parsed before any type is added, but a type refused
    /// by <see cref="Add"/> leaves the ones before it added.
    /// </summary>
    public uint[] AddDeclarations(string text)
    {
        var parsed = new DeclarationParser(GetTil(), getRegisters()).Parse(text);
        var ordinals = new uint[parsed.Count];
        pendingNames = [.. parsed.Select(p => p.Name)];
        try
        {
            for (int i = 0; i < parsed.Count; i++)
            {
                ordinals[i] = Add(parsed[i].Name, parsed[i].Type);
                pendingNames.Remove(parsed[i].Name);
            }
        }
        finally
        {
            pendingNames = null;
        }
        return ordinals;
    }

    /// <summary>
    /// Replaces the type at <paramref name="ordinal"/>. A new name moves the entry to the end of the
    /// bucket, as a rename does.
    /// </summary>
    public void Replace(uint ordinal, string name, TilType type, string? comment = null)
    {
        var til = GetTil();
        int index = FindIndex(til, ordinal);
        byte[] oldName = til.Types[index].Name.ToArray();
        byte[] nameBytes = GetNameBytes(name);
        bool renamed = !nameBytes.AsSpan().SequenceEqual(oldName);
        if (renamed)
            CheckRename(til, ordinal, oldName, nameBytes);
        var oldType = til.GetType(index);
        CheckAppliedSize(til, oldName, oldType, type);
        var oldMembers = GetMembers(til, oldType);

        var encoded = TypeEncoder.Encode(type, target => ResolveReference(til, target, name));
        var planned = PlanCopies(til, name, type, til.NextOrdinal);
        byte[] entry = EncodeEntry(nameBytes, ordinal, encoded, comment);
        var typeEdit = new BucketEdit();
        if (renamed)
        {
            typeEdit.Changes[index] = null;
            typeEdit.Appends.Add(entry);
        }
        else
        {
            typeEdit.Changes[index] = entry;
        }
        var symbolEdit = new BucketEdit();
        AddEnumSymbols(til, symbolEdit, nameBytes, type as EnumType, oldName);
        AddCopies(til, planned, ordinal, typeEdit, symbolEdit);
        Rebuild(til, typeEdit, symbolEdit, planned?.NextOrdinal ?? til.NextOrdinal, null);

        copies = planned;
        try
        {
            UpdateTypeNodes(oldName, oldMembers, oldType is EnumType, nameBytes, type);
        }
        finally
        {
            copies = null;
        }
        if (planned is not null)
            UpdateFolders(tree => AddCopiesToRoot(tree, planned));
    }

    private BaseTypeCopies? PlanCopies(TilFile til, string name, TilType type, uint firstOrdinal) =>
        getBaseTils() is { } bases ? BaseTypeCopies.Plan(til, bases, name, type, firstOrdinal) : null;

    // Copies follow the edited entry in IDA's store order; an edit that copies first fixes the deferred
    // copies of earlier edits in place.
    private void AddCopies(TilFile til, BaseTypeCopies? planned, uint editedOrdinal, BucketEdit typeEdit, BucketEdit symbolEdit)
    {
        if (planned is null)
            return;
        deferredOrdinals.Clear();
        var deferred = new List<BaseTypeCopies.Copy>();
        var order = planned.GetStoreOrder(deferred);
        order.AddRange(deferred);
        foreach (var copy in order)
        {
            byte[] nameBytes = GetNameBytes(copy.Name);
            var encoded = TypeEncoder.Encode(copy.Type, target => planned.GetOrdinal(target, editedOrdinal));
            typeEdit.Appends.Add(EncodeEntry(nameBytes, copy.Ordinal, encoded, copy.Comment, StorageClass.Unknown));
            if (copy.Type is EnumType enumType)
                AddEnumSymbols(til, symbolEdit, nameBytes, enumType, null);
        }
        foreach (var copy in deferred)
            deferredOrdinals.Add(copy.Ordinal);
    }

    private static void AddCopiesToRoot(FolderTree tree, BaseTypeCopies? planned)
    {
        foreach (var copy in planned?.All ?? [])
            tree.AddToRoot(copy.Ordinal);
    }

    /// <summary>Renames the type at <paramref name="ordinal"/>; IDA moves the entry to the end of the bucket.</summary>
    public void Rename(uint ordinal, string name)
    {
        var til = GetTil();
        int index = FindIndex(til, ordinal);
        var entry = til.Types[index];
        byte[] oldName = entry.Name.ToArray();
        byte[] nameBytes = GetNameBytes(name);
        if (nameBytes.AsSpan().SequenceEqual(oldName))
            return;
        CheckRename(til, ordinal, oldName, nameBytes);
        var type = til.GetType(index);
        var oldMembers = GetMembers(til, type);
        var typeEdit = new BucketEdit();
        typeEdit.Changes[index] = null;
        typeEdit.Appends.Add(EncodeEntry(nameBytes, ordinal, new EncodedType(entry.TypeString.ToArray(), entry.FieldNames.ToArray(), entry.FieldComments.ToArray()),
            entry.Comment.ToArray(), entry.StorageClass));
        var symbolEdit = new BucketEdit();
        AddEnumSymbols(til, symbolEdit, nameBytes, type as EnumType, oldName);
        Rebuild(til, typeEdit, symbolEdit, til.NextOrdinal, null);

        UpdateTypeNodes(oldName, oldMembers, type is EnumType, nameBytes, type);
    }

    /// <summary>
    /// Deletes the type at <paramref name="ordinal"/>. Refused while anything refers to it: another
    /// type, an alias, an address type, or an xref to its tid (IDA would undefine those items).
    /// </summary>
    public void Delete(uint ordinal)
    {
        var til = GetTil();
        int index = FindIndex(til, ordinal);
        byte[] name = til.Types[index].Name.ToArray();
        string text = Encoding.UTF8.GetString(name);
        foreach (var (source, target) in til.Aliases)
        {
            if (target == ordinal)
                throw new InvalidOperationException($"local type {ordinal} ({text}) is the target of alias {source}");
        }
        var patterns = GetReferencePatterns(til, name, ordinal, byName: true);
        if (FindTilReference(til, patterns, name) is { } user)
            throw new InvalidOperationException($"local type {ordinal} ({text}) is used by {user}");
        if (FindAddressReference(patterns) is { } ea)
            throw new InvalidOperationException($"local type {ordinal} ({text}) is used by the type at 0x{ea:X}");
        var type = til.GetType(index);
        foreach (string node in GetTidNames(name, type))
        {
            if (store.TryGetNodeId(node, out ulong id) && HasXrefTo(id, fromAddressesOnly: false))
                throw new InvalidOperationException($"local type {ordinal} ({text}): {node} has xrefs; IDA would undefine the items using it");
        }

        var typeEdit = new BucketEdit();
        typeEdit.Changes[index] = null;
        var symbolEdit = new BucketEdit();
        AddEnumSymbols(til, symbolEdit, name, null, name);
        Rebuild(til, typeEdit, symbolEdit, til.NextOrdinal, null);

        foreach (string node in GetTidNames(name, type))
            ReleaseTid(node);
        deferredOrdinals.Remove(ordinal);
        UpdateFolders(tree => tree.Remove(ordinal));
    }

    /// <summary>
    /// Makes <paramref name="source"/> an alias of <paramref name="target"/>: the type at source is
    /// dropped and references to source resolve to target. Refused when items use the source type.
    /// </summary>
    public void SetAlias(uint source, uint target)
    {
        var til = GetTil();
        int index = FindIndex(til, source);
        FindIndex(til, target);
        if (source == target)
            throw new ArgumentException("an alias needs two ordinals", nameof(target));
        foreach (var (from, to) in til.Aliases)
        {
            if (to == source)
                throw new InvalidOperationException($"local type {source} is the target of alias {from}");
        }
        byte[] name = til.Types[index].Name.ToArray();
        var type = til.GetType(index);
        foreach (string node in GetTidNames(name, type))
        {
            if (store.TryGetNodeId(node, out ulong id) && HasXrefTo(id, fromAddressesOnly: true))
                throw new InvalidOperationException($"local type {source}: {node} has xrefs from addresses; IDA would undefine those items");
        }
        if (type is EnumType)
            throw new NotSupportedException($"local type {source} is an enum; aliasing enums was not observed");

        var typeEdit = new BucketEdit();
        typeEdit.Changes[index] = null;
        var aliases = new List<(uint, uint)>(til.Aliases.ToArray()) { (source, target) };
        Rebuild(til, typeEdit, new BucketEdit(), til.NextOrdinal, aliases);

        foreach (string node in GetTidNames(name, type))
            ReleaseTid(node);
        // IDA lists the alias ordinal in the root folder, also when another folder has it.
        UpdateFolders(tree => tree.AddToRoot(source));
    }

    private TilFile GetTil()
    {
        var til = current ?? getStored() ?? throw new NotSupportedException("the database has no local types section");
        if ((til.Header.Flags & TilFlags.Zip) != 0 || (til.Header.Flags & TilFlags.Ordinals) == 0 || til.Header.Format < WideOrdinalFormat)
            throw new NotSupportedException($"local types with TIL format 0x{til.Header.Format:X}, flags {til.Header.Flags} are not edited");
        if (current is null)
            CheckOldTypeNodes(til);
        return til;
    }

    // Databases before IDA 9.0 list structs and enums in `$ structs` and `$ enums` (altval = id + 1,
    // altval -1 = count). IDA converts those without a local type into local types on load.
    private void CheckOldTypeNodes(TilFile til)
    {
        foreach (string list in (string[])["$ structs", "$ enums"])
        {
            if (!store.TryGetNode(list, out var node))
                continue;
            foreach (var record in node.EnumerateTag(NetnodeTag.Alt))
            {
                if ((long)record.Index < 0 || record.Index == uint.MaxValue)
                    continue;
                ulong id = NetnodeKey.ReadLittleEndian(record.Value);
                string? name = store.GetNode(id - 1).GetName();
                if (name is null || til.Types.IndexOf(name) < 0)
                    throw new NotSupportedException($"{list} lists {name ?? $"node 0x{id - 1:X}"}, which is not a local type; IDA converts it into one on load");
            }
        }
    }

    private static int FindIndex(TilFile til, uint ordinal)
    {
        foreach (var (source, _) in til.Aliases)
        {
            if (source == ordinal)
                throw new InvalidOperationException($"ordinal {ordinal} is an alias");
        }
        int index = til.IndexOfOrdinal(ordinal);
        return index >= 0 ? index : throw new KeyNotFoundException($"no local type with ordinal {ordinal}");
    }

    private static byte[] GetNameBytes(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Contains('\0'))
            throw new ArgumentException("a local type needs a name without NUL", nameof(name));
        return Encoding.UTF8.GetBytes(name);
    }

    private static void CheckNewName(TilFile til, byte[] name)
    {
        if (til.Types.IndexOf(name) >= 0)
            throw new InvalidOperationException($"a local type named {Encoding.UTF8.GetString(name)} exists");
        if (til.NextOrdinal == 0 || til.NextOrdinal == uint.MaxValue)
            throw new NotSupportedException($"next ordinal {til.NextOrdinal} cannot be allocated");
    }

    // IDA leaves references by name as they are, so a rename is refused while there are any.
    private void CheckRename(TilFile til, uint ordinal, byte[] oldName, byte[] newName)
    {
        CheckNewName(til, newName);
        string text = Encoding.UTF8.GetString(oldName);
        var patterns = GetReferencePatterns(til, oldName, ordinal, byName: true, byOrdinal: false);
        if (FindTilReference(til, patterns, oldName) is { } user)
            throw new InvalidOperationException($"local type {ordinal} ({text}) is used by name by {user}");
        if (FindAddressReference(patterns) is { } ea)
            throw new InvalidOperationException($"local type {ordinal} ({text}) is used by name by the type at 0x{ea:X}");
    }

    // IDA keeps the items and types that use a type and only queues the items for analysis; a new
    // size would leave them sized for the old one, so it is refused while the tid has xrefs.
    private void CheckAppliedSize(TilFile til, byte[] name, TilType oldType, TilType newType)
    {
        if (!store.TryGetNodeId("$$ " + Encoding.UTF8.GetString(name), out ulong id) || !HasXrefTo(id, fromAddressesOnly: false))
            return;
        long oldSize = TryGetSize(til, oldType);
        long newSize = TryGetSize(til, newType);
        if (oldSize < 0 || oldSize != newSize)
            throw new InvalidOperationException($"local type {Encoding.UTF8.GetString(name)} is used by items or other types and its size changes ({oldSize} to {newSize})");
    }

    private static long TryGetSize(TilFile til, TilType type)
    {
        try
        {
            return TypeLayout.GetSize(til, type);
        }
        catch (InvalidDataException)
        {
            return -1;
        }
    }

    private static byte[] EncodeEntry(byte[] name, uint ordinal, EncodedType encoded, string? comment) =>
        EncodeEntry(name, ordinal, encoded, comment is null ? [] : Encoding.UTF8.GetBytes(comment), StorageClass.Unknown);

    private static byte[] EncodeEntry(byte[] name, ulong ordinal, EncodedType encoded, byte[] comment, StorageClass storageClass)
    {
        uint flags = ordinal > uint.MaxValue ? WideEntryFlags : EntryFlags;
        byte[] entry = new byte[TilEntryWriter.GetEntryLength(flags, name, encoded.TypeString, comment, encoded.FieldNames, encoded.FieldComments, wideOrdinals: true)];
        TilEntryWriter.WriteEntry(flags, name, ordinal, encoded.TypeString, comment, encoded.FieldNames, encoded.FieldComments, storageClass, wideOrdinals: true, entry);
        return entry;
    }

    // Enum members are also symbols: name, the value as ordinal, type = typedef by name to the enum.
    // A symbol whose member stays keeps its place; removed ones go, new ones are appended.
    private static void AddEnumSymbols(TilFile til, BucketEdit edit, byte[] name, EnumType? type, byte[]? oldName)
    {
        var members = new Dictionary<string, EnumMember>();
        if (type is not null)
        {
            foreach (var member in type.Members)
            {
                if (!string.IsNullOrEmpty(member.Name))
                    members[member.Name] = member;
            }
        }
        byte[] typeString = GetTypedefString(name);
        var kept = new HashSet<string>();
        if (oldName is not null)
        {
            byte[] oldTypeString = GetTypedefString(oldName);
            for (int i = 0; i < til.Symbols.Count; i++)
            {
                var symbol = til.Symbols[i];
                if (!symbol.TypeString.SequenceEqual(oldTypeString))
                    continue;
                string symbolName = symbol.GetName();
                if (members.TryGetValue(symbolName, out var member))
                {
                    edit.Changes[i] = EncodeSymbol(symbol.Name.ToArray(), member.Value, typeString);
                    kept.Add(symbolName);
                }
                else
                {
                    edit.Changes[i] = null;
                }
            }
        }
        if (type is null)
            return;
        foreach (var member in type.Members)
        {
            if (!string.IsNullOrEmpty(member.Name) && kept.Add(member.Name))
                edit.Appends.Add(EncodeSymbol(Encoding.UTF8.GetBytes(member.Name), member.Value, typeString));
        }
    }

    private static byte[] EncodeSymbol(byte[] name, ulong value, byte[] typeString) =>
        EncodeEntry(name, value, new EncodedType(typeString, [], []), [], StorageClass.Unknown);

    private static byte[] GetTypedefString(byte[] name)
    {
        var output = new ArrayBufferWriter<byte>(name.Length + 3);
        output.GetSpan(1)[0] = TypedefByte;
        output.Advance(1);
        WritePString(output, name);
        return output.WrittenSpan.ToArray();
    }

    private static void WritePString(IBufferWriter<byte> output, ReadOnlySpan<byte> text)
    {
        TypeEncoder.WriteDt(output, text.Length);
        BufferWriting.WriteBytes(output, text);
    }

    // Byte forms a type string uses to refer to a local type: p_string name, p_string "#" + de ordinal
    // (also for alias ordinals that resolve to it).
    private static List<byte[]> GetReferencePatterns(TilFile til, byte[] name, uint ordinal, bool byName, bool byOrdinal = true)
    {
        var patterns = new List<byte[]>();
        if (byName)
        {
            var output = new ArrayBufferWriter<byte>();
            WritePString(output, name);
            patterns.Add(output.WrittenSpan.ToArray());
        }
        if (byOrdinal)
        {
            patterns.Add(GetOrdinalPattern(ordinal));
            foreach (var (source, target) in til.Aliases)
            {
                if (target == ordinal)
                    patterns.Add(GetOrdinalPattern(source));
            }
        }
        return patterns;
    }

    private static byte[] GetOrdinalPattern(uint ordinal)
    {
        var de = new ArrayBufferWriter<byte>(8);
        de.GetSpan(1)[0] = (byte)'#';
        de.Advance(1);
        TypeEncoder.WriteDe(de, ordinal);
        var output = new ArrayBufferWriter<byte>(10);
        WritePString(output, de.WrittenSpan);
        return output.WrittenSpan.ToArray();
    }

    private static bool Contains(ReadOnlySpan<byte> data, List<byte[]> patterns)
    {
        foreach (byte[] pattern in patterns)
        {
            if (data.IndexOf(pattern) >= 0)
                return true;
        }
        return false;
    }

    // Another type or symbol whose type string has one of the patterns; the type's own enum
    // member symbols do not count.
    private static string? FindTilReference(TilFile til, List<byte[]> patterns, byte[] name)
    {
        for (int i = 0; i < til.Types.Count; i++)
        {
            var entry = til.Types[i];
            if (!entry.Name.SequenceEqual(name) && Contains(entry.TypeString, patterns))
                return $"local type {entry.Ordinal} ({entry.GetName()})";
        }
        byte[] ownSymbols = GetTypedefString(name);
        for (int i = 0; i < til.Symbols.Count; i++)
        {
            var entry = til.Symbols[i];
            if (!entry.TypeString.SequenceEqual(ownSymbols) && Contains(entry.TypeString, patterns))
                return $"symbol {entry.GetName()}";
        }
        return null;
    }

    // Address types: supvals NSUP_TYPEINFO (0x3000, 0x1000 slots) and NSUP_OPTYPES (0x9000, 0x100000
    // slots) of address nodes ([sdk nalt.hpp]).
    private ulong? FindAddressReference(List<byte[]> patterns)
    {
        int word = store.WordSize;
        int keyLength = 1 + word + 1 + word;
        foreach (var record in store.Tree.EnumeratePrefix("."u8))
        {
            var key = record.Key;
            if (key.Length != keyLength || key[1 + word] != (byte)NetnodeTag.Sup)
                continue;
            ulong node = NetnodeKey.ReadWord(key[1..], word);
            if (node >= store.InternalNodeBase)
                continue;
            ulong index = NetnodeKey.ReadWord(key[(2 + word)..], word);
            if (index is (>= 0x3000 and < 0x4000) or (>= 0x9000 and < 0x109000) && Contains(record.Value, patterns))
                return node;
        }
        return null;
    }

    private bool HasXrefTo(ulong tid, bool fromAddressesOnly)
    {
        foreach (var record in store.GetNode(tid).EnumerateTag(NetnodeTag.DataXrefFrom))
        {
            if (!fromAddressesOnly || record.Index < store.InternalNodeBase)
                return true;
        }
        return false;
    }

    // Tid node names: the type, then its udt members as "type.member" or its enum members by name.
    private static List<string> GetTidNames(byte[] name, TilType type)
    {
        string typeName = Encoding.UTF8.GetString(name);
        var names = new List<string> { "$$ " + typeName };
        foreach (string member in GetMemberNames(type))
            names.Add(type is EnumType ? "$$ " + member : $"$$ {typeName}.{member}");
        return names;
    }

    private static IEnumerable<string> GetMemberNames(TilType type)
    {
        if (type is UdtType udt)
        {
            for (int i = 0; i < udt.Members.Length; i++)
                yield return GetMemberName(udt, i);
        }
        else if (type is EnumType enumType)
        {
            foreach (var member in enumType.Members)
            {
                if (!string.IsNullOrEmpty(member.Name))
                    yield return member.Name;
            }
        }
    }

    private void CreateTypeNodes(byte[] name, TilType type)
    {
        string typeName = Encoding.UTF8.GetString(name);
        var typeNode = store.CreateNode("$$ " + typeName);
        AddTypeNodeContents(typeNode.Id, typeName, type);
    }

    // A copy's tid comes before the nodes of the copies it makes, its member nodes after them.
    private void CreateCopyNodes(BaseTypeCopies.Copy copy)
    {
        copy.HasNodes = true;
        var node = store.CreateNode("$$ " + copy.Name);
        if (copy.Name.Contains("::$", StringComparison.Ordinal))
            node.SetSupval(0, [1], NetnodeTag.Alt);
        foreach (var child in copy.Children)
        {
            if (!child.HasNodes)
                CreateCopyNodes(child);
        }
        AddTypeNodeContents(node.Id, copy.Name, copy.Type);
    }

    // The typedef xref, then the member nodes with their xrefs.
    private void AddTypeNodeContents(ulong typeNode, string typeName, TilType type)
    {
        if (GetXrefTarget(type) is { } typeTarget)
            AddMemberXref(typeNode, typeTarget);
        if (type is EnumType enumType)
        {
            foreach (string member in GetMemberNames(enumType))
                store.CreateNode("$$ " + member);
            return;
        }
        if (type is not UdtType udt)
            return;
        for (int i = 0; i < udt.Members.Length; i++)
        {
            var node = store.CreateNode($"$$ {typeName}.{GetMemberName(udt, i)}");
            if (GetXrefTarget(udt.Members[i].Type) is { } target)
                AddMemberXref(node.Id, target);
        }
    }

    // IDA names the tid node of an unnamed member by its index.
    private static string GetMemberName(UdtType udt, int index) =>
        string.IsNullOrEmpty(udt.Members[index].Name) ? $"anonymous_{index}" : udt.Members[index].Name!;

    private readonly record struct MemberInfo(string Name, long BitOffset, TilType? Type);

    private static List<MemberInfo> GetMembers(TilFile til, TilType type)
    {
        var members = new List<MemberInfo>();
        if (type is UdtType udt)
        {
            long[]? offsets;
            try
            {
                offsets = TypeLayout.GetUdtLayout(til, udt).BitOffsets;
            }
            catch (InvalidDataException)
            {
                offsets = null;
            }
            for (int i = 0; i < udt.Members.Length; i++)
                members.Add(new(GetMemberName(udt, i), offsets?[i] ?? -1, udt.Members[i].Type));
        }
        else
        {
            foreach (string name in GetMemberNames(type))
                members.Add(new(name, -1, null));
        }
        return members;
    }

    // A member keeps its tid node when a new member has its name, else when a new struct member
    // without one starts at the same bit offset (renamed then). The other old nodes are released
    // first, then nodes for the remaining new members are created (IDA's order, seen in the ids).
    private void UpdateTypeNodes(byte[] oldName, List<MemberInfo> oldMembers, bool wasEnum, byte[] newName, TilType newType)
    {
        string oldText = Encoding.UTF8.GetString(oldName);
        string newText = Encoding.UTF8.GetString(newName);
        bool isEnum = newType is EnumType;
        string GetNodeName(string typeName, string member, bool enumMember) => enumMember ? "$$ " + member : $"$$ {typeName}.{member}";

        var newMembers = GetMembers(current!, newType);
        var reused = new Dictionary<int, MemberInfo>();
        var left = new List<MemberInfo>();
        if (isEnum == wasEnum)
        {
            var byName = new Dictionary<string, int>();
            for (int i = 0; i < newMembers.Count; i++)
                byName.TryAdd(newMembers[i].Name, i);
            foreach (var old in oldMembers)
            {
                if (byName.TryGetValue(old.Name, out int i) && !reused.ContainsKey(i))
                    reused[i] = old;
                else
                    left.Add(old);
            }
            for (int i = 0; i < newMembers.Count && !isEnum; i++)
            {
                if (reused.ContainsKey(i) || newMembers[i].BitOffset < 0)
                    continue;
                int match = left.FindIndex(old => old.BitOffset == newMembers[i].BitOffset);
                if (match >= 0)
                {
                    reused[i] = left[match];
                    left.RemoveAt(match);
                }
            }
        }
        else
        {
            left.AddRange(oldMembers);
        }
        foreach (var old in left)
            ReleaseTid(GetNodeName(oldText, old.Name, wasEnum));

        if (!store.TryGetNodeId("$$ " + oldText, out ulong typeId))
            typeId = store.CreateNode("$$ " + newText).Id;
        else if (oldText != newText)
            store.GetNode(typeId).SetName("$$ " + newText);
        RemoveOutgoingXrefs(typeId);
        if (GetXrefTarget(newType) is { } typeTarget)
            AddMemberXref(typeId, typeTarget);

        for (int i = 0; i < newMembers.Count; i++)
        {
            var member = newMembers[i];
            string nodeName = GetNodeName(newText, member.Name, isEnum);
            Netnode node;
            if (reused.TryGetValue(i, out var old) && store.TryGetNodeId(GetNodeName(oldText, old.Name, wasEnum), out ulong id))
            {
                node = store.GetNode(id);
                if (node.GetName() != nodeName)
                    node.SetName(nodeName);
                RemoveOutgoingXrefs(id);
            }
            else
            {
                node = store.CreateNode(nodeName);
            }
            if (member.Type is not null && GetXrefTarget(member.Type) is { } target)
                AddMemberXref(node.Id, target);
        }
    }

    // A member or typedef whose type, arrays stripped, names a local type has an xref to that type's
    // tid ('=' payload references excepted).
    private ulong? GetXrefTarget(TilType type)
    {
        while (type is ArrayType array)
            type = array.Element;
        if (type is not ReferenceType reference || reference.IsTypeStringPayload)
            return null;
        var til = current!;
        string? name = reference.Name;
        if (name is null)
        {
            int index = til.IndexOfOrdinal(reference.Ordinal);
            if (index < 0)
                return null;
            name = til.Types[index].GetName();
        }
        if (copies is not null && copies.ByName.TryGetValue(name, out var copy) && !copy.HasNodes)
            CreateCopyNodes(copy);
        if (til.Types.IndexOf(name) < 0)
            return null;
        return store.TryGetNodeId("$$ " + name, out ulong id) ? id : store.CreateNode("$$ " + name).Id;
    }

    private void AddMemberXref(ulong member, ulong target)
    {
        store.GetNode(member).SetSupval(target, MemberXrefType, NetnodeTag.DataXrefTo);
        store.GetNode(target).SetSupval(member, MemberXrefType, NetnodeTag.DataXrefFrom);
    }

    private void RemoveOutgoingXrefs(ulong id)
    {
        var node = store.GetNode(id);
        var targets = new List<ulong>();
        foreach (var record in node.EnumerateTag(NetnodeTag.DataXrefTo))
            targets.Add(record.Index);
        foreach (ulong target in targets)
        {
            node.DeleteSupval(target, NetnodeTag.DataXrefTo);
            store.GetNode(target).DeleteSupval(id, NetnodeTag.DataXrefFrom);
        }
    }

    // Releases a tid node and both sides of its xrefs.
    private void ReleaseTid(string name)
    {
        if (!store.TryGetNodeId(name, out ulong id))
            return;
        RemoveOutgoingXrefs(id);
        var sources = new List<ulong>();
        foreach (var record in store.GetNode(id).EnumerateTag(NetnodeTag.DataXrefFrom))
            sources.Add(record.Index);
        foreach (ulong source in sources)
            store.GetNode(source).DeleteSupval(id, NetnodeTag.DataXrefTo);
        store.ReleaseNode(id);
    }

    private void UpdateFolders(Action<FolderTree> change)
    {
        if (!store.TryGetNode(FolderNode, out var node) || !FolderTree.TryLoad(node, folderEdits, out var tree))
            return;
        change(tree);
        tree.Save();
    }

    private sealed class BucketEdit
    {
        // Entry index -> new entry bytes, or null to drop the entry.
        public Dictionary<int, byte[]?> Changes { get; } = [];
        public List<byte[]> Appends { get; } = [];
    }

    // Writes the section again from the current one with the bucket edits applied (spec: TIL, Body).
    private void Rebuild(TilFile til, BucketEdit types, BucketEdit symbols, uint nextOrdinal, List<(uint, uint)>? aliases)
    {
        var aliasList = aliases ?? [.. til.Aliases.ToArray()];
        byte[] header = til.Header.RawBytes.ToArray();
        var flags = til.Header.Flags;
        if (aliasList.Count > 0)
            flags |= TilFlags.Aliases;
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(HeaderFlagsOffset), (uint)flags);

        var output = new ArrayBufferWriter<byte>(til.Length + 1024);
        BufferWriting.WriteBytes(output, header);
        WriteBucket(til.Symbols, symbols, output, null);
        TilWriter.WriteOrdinals(flags, nextOrdinal, aliasList.ToArray(), output);
        WriteBucket(til.Types, types, output, deferredOrdinals);
        if ((flags & TilFlags.Macros) != 0)
            TilWriter.WriteBucket(til.Macros, zip: false, output);
        BufferWriting.WriteBytes(output, til.TrailingBytes);

        byte[] bytes = GC.AllocateUninitializedArray<byte>(output.WrittenCount, pinned: true);
        output.WrittenSpan.CopyTo(bytes);
        var rebuilt = TilFile.FromPinnedBytes(bytes);
        rebuilt.PointerSize = til.PointerSize;
        rebuilt.Compiler = til.Compiler;
        current = rebuilt;
    }

    // Entries with a deferred ordinal stay at the end, after the appended ones.
    private static void WriteBucket(TilBucket bucket, BucketEdit edit, IBufferWriter<byte> output, HashSet<ulong>? deferred)
    {
        var entries = new ArrayBufferWriter<byte>(bucket.Size + 256);
        int count = 0;
        var moved = new List<int>();
        for (int i = 0; i < bucket.Count; i++)
        {
            if (deferred is { Count: > 0 } && deferred.Contains(bucket[i].Ordinal) && !edit.Changes.ContainsKey(i))
            {
                moved.Add(i);
                continue;
            }
            if (edit.Changes.TryGetValue(i, out byte[]? changed))
            {
                if (changed is null)
                    continue;
                BufferWriting.WriteBytes(entries, changed);
            }
            else
            {
                BufferWriting.WriteBytes(entries, bucket[i].Raw);
            }
            count++;
        }
        foreach (byte[] entry in edit.Appends)
        {
            BufferWriting.WriteBytes(entries, entry);
            count++;
        }
        foreach (int i in moved)
        {
            BufferWriting.WriteBytes(entries, bucket[i].Raw);
            count++;
        }
        TilWriter.WriteBucket(count, entries.WrittenCount, zip: false, o => BufferWriting.WriteBytes(o, entries.WrittenSpan), output);
    }
}
