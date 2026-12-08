using System.Text;
using IdbParser.Netnodes;

namespace IdbParser.Database;

/// <summary>List views IDA keeps a folder tree for (`$ dirtree/*` nodes).</summary>
public enum FolderView
{
    Names,
    Functions,
    LocalTypes,
    Structs,
    Enums,
    Imports,
}

/// <summary>One folder of a folder tree: its record fields and entries in stored order.</summary>
public sealed class Folder
{
    internal readonly List<ulong> values = [];
    internal readonly List<bool> isFolder = [];

    internal Folder()
    {
    }

    public ulong Index { get; internal set; }

    /// <summary>Record form: 1 from IDA 7.6 on, 0 in IDA 7.5.</summary>
    public byte Version { get; internal set; }

    public byte[] RawName { get; internal set; } = [];

    public string Name => Encoding.UTF8.GetString(RawName);

    public ulong Parent { get; internal set; }

    /// <summary>Bit 2 (4): entries are kept in ascending order; IDA 9 sets it on new trees.</summary>
    public uint Flags { get; internal set; }

    /// <summary>Entry values: folder indexes for subfolders, inodes (address or ordinal) otherwise.</summary>
    public IReadOnlyList<ulong> Values => values;

    public IReadOnlyList<bool> IsFolder => isFolder;

    /// <summary>Number of stored entry groups (version 0 records).</summary>
    internal int Groups { get; set; }

    internal bool Changed { get; set; }
}

/// <summary>State one table keeps for its folder tree across edits.</summary>
internal sealed class FolderTreeEdits
{
    /// <summary>Inodes removed this session: (folder index, position) of each entry.</summary>
    public Dictionary<ulong, List<(ulong Folder, int Position)>> Removed { get; } = [];

    /// <summary>Folder records as stored before the session changed them.</summary>
    public Dictionary<ulong, (byte[] Bytes, Folder Decoded)> Original { get; } = [];
}

/// <summary>
/// A `$ dirtree/*` folder tree (spec: ID0 folder trees). Folder i is a blob at `S i * 0x10000`;
/// folder 0 is the root.
/// </summary>
public sealed class FolderTree
{
    internal const ulong FolderStride = 0x10000;
    private const byte Version = 1;
    private const uint SortedFlag = 4;

    private readonly Netnode node;
    private readonly FolderTreeEdits edits;
    private readonly SortedDictionary<ulong, Folder> folders;
    private Dictionary<ulong, List<Folder>>? inodeFolders;

    private FolderTree(Netnode node, SortedDictionary<ulong, Folder> folders, FolderTreeEdits edits)
    {
        this.node = node;
        this.edits = edits;
        this.folders = folders;
    }

    public IReadOnlyCollection<Folder> Folders => folders.Values;

    public Folder Root => folders[0];

    public bool TryGetFolder(ulong index, out Folder folder) => folders.TryGetValue(index, out folder!);

    /// <summary>Path from the root, "/" for the root itself, e.g. "/A/B".</summary>
    public string GetPath(Folder folder)
    {
        if (folder.Index == 0)
            return "/";
        var parts = new List<string>();
        var at = folder;
        while (at.Index != 0 && parts.Count <= folders.Count)
        {
            parts.Add(at.Name);
            if (!folders.TryGetValue(at.Parent, out at!))
                break;
        }
        parts.Reverse();
        return "/" + string.Join('/', parts);
    }

    /// <summary>Reads every folder; false when a record is not in the known form.</summary>
    internal static bool TryLoad(Netnode node, out FolderTree tree) => TryLoad(node, new FolderTreeEdits(), out tree);

    /// <summary>Reads every folder; <paramref name="edits"/> carries state across the session's edits.</summary>
    internal static bool TryLoad(Netnode node, FolderTreeEdits edits, out FolderTree tree)
    {
        tree = null!;
        if (node.Id == 0 || node.IsDefault)
            return false;
        var folders = new SortedDictionary<ulong, Folder>();
        bool any = node.TryGetFirstIndex(NetnodeTag.Sup, out ulong index);
        while (any)
        {
            if (index % FolderStride != 0)
                return false;
            if (!TryDecode(index / FolderStride, node.GetBlob(index, NetnodeTag.Sup), node.WordSize, out var folder))
                return false;
            folders.Add(folder.Index, folder);
            any = node.TryGetNextIndex(NetnodeTag.Sup, index + FolderStride - 1, out index);
        }
        if (!folders.ContainsKey(0))
            return false;
        tree = new FolderTree(node, folders, edits);
        return true;
    }

    /// <summary>Folders that hold <paramref name="inode"/>; IDA can link one inode into several.</summary>
    public IReadOnlyList<Folder> FindFolders(ulong inode)
    {
        if (inodeFolders is null)
        {
            inodeFolders = [];
            foreach (var folder in folders.Values)
            {
                for (int i = 0; i < folder.values.Count; i++)
                {
                    if (!folder.IsFolder[i])
                        Link(folder.Values[i], folder);
                }
            }
        }
        return inodeFolders.TryGetValue(inode, out var list) ? list : [];
    }

    /// <summary>
    /// Adds <paramref name="inode"/> to the root folder: before the first larger inode in a sorted
    /// folder (flags bit 2), at the end otherwise. An inode removed earlier in the session first goes
    /// back where it was, since IDA drops deleted inodes from their folders only when it saves.
    /// </summary>
    internal void AddToRoot(ulong inode)
    {
        if (edits.Removed.Remove(inode, out var places))
        {
            foreach (var (index, position) in places)
            {
                if (folders.TryGetValue(index, out var folder) && !FindFolders(inode).Contains(folder))
                    Insert(folder, Math.Min(position, folder.values.Count), inode);
            }
        }
        var root = folders[0];
        if (FindFolders(inode).Contains(root))
            return;
        int at = root.values.Count;
        if ((root.Flags & SortedFlag) != 0)
        {
            at = 0;
            while (at < root.values.Count && (root.isFolder[at] || root.values[at] < inode))
                at++;
        }
        Insert(root, at, inode);
    }

    /// <summary>Removes <paramref name="inode"/> from every folder; folders stay, even when empty.</summary>
    internal void Remove(ulong inode)
    {
        var places = new List<(ulong, int)>();
        foreach (var folder in FindFolders(inode))
        {
            for (int i = 0; i < folder.values.Count; i++)
            {
                if (!folder.isFolder[i] && folder.values[i] == inode)
                {
                    Track(folder);
                    folder.values.RemoveAt(i);
                    folder.isFolder.RemoveAt(i);
                    places.Add((folder.Index, i));
                    break;
                }
            }
        }
        inodeFolders!.Remove(inode);
        if (places.Count > 0)
            edits.Removed[inode] = places;
    }

    private void Insert(Folder folder, int at, ulong inode)
    {
        Track(folder);
        folder.values.Insert(at, inode);
        folder.isFolder.Insert(at, false);
        Link(inode, folder);
    }

    // Keeps the record as loaded before the session's first change, to write it back unchanged
    // when later edits restore the folder's entries.
    private void Track(Folder folder)
    {
        folder.Changed = true;
        if (!edits.Original.ContainsKey(folder.Index))
        {
            byte[] stored = node.GetBlob(folder.Index * FolderStride, NetnodeTag.Sup);
            TryDecode(folder.Index, stored, node.WordSize, out var decoded);
            edits.Original[folder.Index] = (stored, decoded);
        }
    }

    private void Link(ulong inode, Folder folder)
    {
        if (!inodeFolders!.TryGetValue(inode, out var list))
            inodeFolders[inode] = list = [];
        list.Add(folder);
    }

    /// <summary>Writes the changed folders back to the node, in the version 1 form as IDA 9 does.</summary>
    internal void Save()
    {
        foreach (var folder in folders.Values)
        {
            if (!folder.Changed)
                continue;
            var (original, stored) = edits.Original[folder.Index];
            if (stored.values.Count == folder.values.Count && stored.values.SequenceEqual(folder.values) && stored.isFolder.SequenceEqual(folder.isFolder))
            {
                node.SetBlob(folder.Index * FolderStride, NetnodeTag.Sup, original);
            }
            else
            {
                folder.Version = Version;
                node.SetBlob(folder.Index * FolderStride, NetnodeTag.Sup, Encode(folder, node.WordSize));
            }
            folder.Changed = false;
        }
    }

    // Record (spec: folder trees): u8 version, name + NUL, ea parent, then
    // version 1: dd flags, dd count, count ea deltas from 0, dd runs alternating folders and inodes;
    // version 0: u8 flags, then groups (dd count, ea first value, count - 1 ea deltas) alternating
    // folders and inodes, folders first. An ea is a dd in 32-bit databases, a dq otherwise.
    internal static bool TryDecode(ulong index, ReadOnlySpan<byte> data, int wordSize, out Folder folder)
    {
        folder = null!;
        if (data.IsEmpty || data[0] > Version)
            return false;
        int nul = data[1..].IndexOf((byte)0);
        if (nul < 0)
            return false;
        ulong mask = wordSize == 8 ? ulong.MaxValue : uint.MaxValue;
        try
        {
            var reader = new PackedReader(data[(2 + nul)..]);
            byte version = data[0];
            ulong parent = reader.ReadEa(wordSize);
            uint flags = version == 0 ? reader.ReadByte() : reader.ReadDd();
            folder = new Folder
            {
                Index = index,
                Version = version,
                RawName = data.Slice(1, nul).ToArray(),
                Parent = parent,
                Flags = flags,
            };
            if (flags is not (0 or 4))
                return false;
            return version == 0 ? TryDecodeGroups(ref reader, wordSize, mask, folder) : TryDecodeRuns(ref reader, wordSize, mask, folder);
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    private static bool TryDecodeRuns(ref PackedReader reader, int wordSize, ulong mask, Folder folder)
    {
        uint count = reader.ReadDd();
        if (count > reader.Remaining)
            return false;
        ulong value = 0;
        for (uint i = 0; i < count; i++)
        {
            value = (value + reader.ReadEa(wordSize)) & mask;
            folder.values.Add(value);
        }
        bool isFolder = true;
        while (folder.isFolder.Count < count)
        {
            uint run = reader.ReadDd();
            if (run > count - folder.isFolder.Count)
                return false;
            for (uint i = 0; i < run; i++)
                folder.isFolder.Add(isFolder);
            isFolder = !isFolder;
        }
        if (count == 0)
            reader.ReadDd();
        return reader.IsAtEnd;
    }

    private static bool TryDecodeGroups(ref PackedReader reader, int wordSize, ulong mask, Folder folder)
    {
        bool isFolder = true;
        while (!reader.IsAtEnd)
        {
            uint count = reader.ReadDd();
            if (count > reader.Remaining)
                return false;
            ulong value = 0;
            for (uint i = 0; i < count; i++)
            {
                value = (value + reader.ReadEa(wordSize)) & mask;
                folder.values.Add(value);
                folder.isFolder.Add(isFolder);
            }
            folder.Groups++;
            isFolder = !isFolder;
        }
        return true;
    }

    internal static byte[] Encode(Folder folder, int wordSize)
    {
        int count = folder.values.Count;
        int eaLength = PackedWriter.GetEaMaxLength(wordSize);
        var buffer = new byte[2 + folder.RawName.Length + eaLength + 2 * PackedWriter.MaxDdLength + count * (eaLength + 2 * PackedWriter.MaxDdLength) + 2 * PackedWriter.MaxDdLength];
        buffer[0] = folder.Version;
        folder.RawName.CopyTo(buffer.AsSpan(1));
        var writer = new PackedWriter(buffer.AsSpan(2 + folder.RawName.Length));
        writer.WriteEa(folder.Parent, wordSize);
        if (folder.Version == 0)
            EncodeGroups(ref writer, wordSize, folder);
        else
            EncodeRuns(ref writer, wordSize, folder);
        return buffer.AsSpan(0, 2 + folder.RawName.Length + writer.Position).ToArray();
    }

    private static void EncodeRuns(ref PackedWriter writer, int wordSize, Folder folder)
    {
        int count = folder.values.Count;
        writer.WriteDd(folder.Flags);
        writer.WriteDd((uint)count);
        ulong previous = 0;
        foreach (ulong value in folder.Values)
        {
            writer.WriteEa(value - previous, wordSize);
            previous = value;
        }
        bool isFolder = true;
        int at = 0;
        do
        {
            writer.WriteDd((uint)CountRun(folder, at, isFolder));
            at += CountRun(folder, at, isFolder);
            isFolder = !isFolder;
        }
        while (at < count);
    }

    // Writes at least the stored number of groups, so an empty trailing group stays.
    private static void EncodeGroups(ref PackedWriter writer, int wordSize, Folder folder)
    {
        writer.WriteByte((byte)folder.Flags);
        bool isFolder = true;
        int at = 0;
        for (int group = 0; at < folder.values.Count || group < folder.Groups; group++)
        {
            int run = CountRun(folder, at, isFolder);
            writer.WriteDd((uint)run);
            ulong previous = 0;
            for (int i = at; i < at + run; i++)
            {
                writer.WriteEa(folder.Values[i] - previous, wordSize);
                previous = folder.Values[i];
            }
            at += run;
            isFolder = !isFolder;
        }
    }

    private static int CountRun(Folder folder, int at, bool isFolder)
    {
        int run = 0;
        while (at + run < folder.values.Count && folder.IsFolder[at + run] == isFolder)
            run++;
        return run;
    }
}
