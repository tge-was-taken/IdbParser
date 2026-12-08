using IdbParser.Netnodes;

namespace IdbParser.Database;

/// <summary>One folder of a folder tree: its record fields and entries in stored order.</summary>
internal sealed class DirTreeFolder
{
    public required ulong Index { get; init; }
    public required byte[] Name { get; init; }
    public required ulong Parent { get; init; }

    /// <summary>4 in IDA 9 records, 0 in IDA 7.7 ones; IDA 7.6 and older records lack the field.</summary>
    public required uint Flags { get; init; }

    /// <summary>Entry values: folder indexes for subfolders, inodes (addresses for names) otherwise.</summary>
    public List<ulong> Values { get; } = [];

    public List<bool> IsFolder { get; } = [];

    public bool Changed { get; set; }
}

/// <summary>
/// A `$ dirtree/*` folder tree in the IDA 9 record form (spec: ID0 folder trees). Folder i is a blob
/// at `S i * 0x10000`; folder 0 is the root.
/// </summary>
internal sealed class DirTree
{
    internal const ulong FolderStride = 0x10000;
    private const byte Version = 1;

    /// <summary>First database version (IDA 7.7) whose records have the flags field.</summary>
    internal const ulong FirstVersion = 770;

    private readonly Netnode node;
    private readonly SortedDictionary<ulong, DirTreeFolder> folders;
    private Dictionary<ulong, List<DirTreeFolder>>? inodeFolders;

    private DirTree(Netnode node, SortedDictionary<ulong, DirTreeFolder> folders)
    {
        this.node = node;
        this.folders = folders;
    }

    public IReadOnlyCollection<DirTreeFolder> Folders => folders.Values;

    /// <summary>Reads every folder; false when a record is not in the known form.</summary>
    public static bool TryLoad(Netnode node, out DirTree tree)
    {
        tree = null!;
        if (node.Id == 0 || node.IsDefault)
            return false;
        var folders = new SortedDictionary<ulong, DirTreeFolder>();
        bool any = node.TryGetFirstIndex(NetnodeTag.Sup, out ulong index);
        while (any)
        {
            if (index % FolderStride != 0)
                return false;
            if (!TryDecode(index / FolderStride, node.GetBlob(index, NetnodeTag.Sup), out var folder))
                return false;
            folders.Add(folder.Index, folder);
            any = node.TryGetNextIndex(NetnodeTag.Sup, index + FolderStride - 1, out index);
        }
        if (!folders.ContainsKey(0))
            return false;
        tree = new DirTree(node, folders);
        return true;
    }

    /// <summary>Folders that hold <paramref name="inode"/>; IDA can link one inode into several.</summary>
    public IReadOnlyList<DirTreeFolder> FindFolders(ulong inode)
    {
        if (inodeFolders is null)
        {
            inodeFolders = [];
            foreach (var folder in folders.Values)
            {
                for (int i = 0; i < folder.Values.Count; i++)
                {
                    if (!folder.IsFolder[i])
                        Link(folder.Values[i], folder);
                }
            }
        }
        return inodeFolders.TryGetValue(inode, out var list) ? list : [];
    }

    /// <summary>Adds <paramref name="inode"/> to the root folder, before the first larger inode.</summary>
    public void AddToRoot(ulong inode)
    {
        var root = folders[0];
        if (FindFolders(inode).Contains(root))
            return;
        int at = 0;
        while (at < root.Values.Count && (root.IsFolder[at] || root.Values[at] < inode))
            at++;
        root.Values.Insert(at, inode);
        root.IsFolder.Insert(at, false);
        root.Changed = true;
        Link(inode, root);
    }

    /// <summary>Removes <paramref name="inode"/> from every folder; folders stay, even when empty.</summary>
    public void Remove(ulong inode)
    {
        foreach (var folder in FindFolders(inode))
        {
            for (int i = 0; i < folder.Values.Count; i++)
            {
                if (!folder.IsFolder[i] && folder.Values[i] == inode)
                {
                    folder.Values.RemoveAt(i);
                    folder.IsFolder.RemoveAt(i);
                    break;
                }
            }
            folder.Changed = true;
        }
        inodeFolders!.Remove(inode);
    }

    private void Link(ulong inode, DirTreeFolder folder)
    {
        if (!inodeFolders!.TryGetValue(inode, out var list))
            inodeFolders[inode] = list = [];
        list.Add(folder);
    }

    /// <summary>Writes the changed folders back to the node.</summary>
    public void Save()
    {
        foreach (var folder in folders.Values)
        {
            if (!folder.Changed)
                continue;
            node.SetBlob(folder.Index * FolderStride, NetnodeTag.Sup, Encode(folder));
            folder.Changed = false;
        }
    }

    // Record: u8 version 1, name + NUL, dq parent folder, dd flags, dd count, count entry deltas
    // (dq, from 0, wrapping), then dd run lengths alternating folders and inodes, folders first,
    // until they add up to count.
    internal static bool TryDecode(ulong index, ReadOnlySpan<byte> data, out DirTreeFolder folder)
    {
        folder = null!;
        if (data.IsEmpty || data[0] != Version)
            return false;
        int nul = data[1..].IndexOf((byte)0);
        if (nul < 0)
            return false;
        try
        {
            var reader = new PackedReader(data[(2 + nul)..]);
            folder = new DirTreeFolder
            {
                Index = index,
                Name = data.Slice(1, nul).ToArray(),
                Parent = reader.ReadDq(),
                Flags = reader.ReadDd(),
            };
            if (folder.Flags is not (0 or 4))
                return false;
            uint count = reader.ReadDd();
            if (count > reader.Remaining)
                return false;
            ulong value = 0;
            for (uint i = 0; i < count; i++)
            {
                value += reader.ReadDq();
                folder.Values.Add(value);
            }
            bool isFolder = true;
            while (folder.IsFolder.Count < count)
            {
                uint run = reader.ReadDd();
                if (run > count - folder.IsFolder.Count)
                    return false;
                for (uint i = 0; i < run; i++)
                    folder.IsFolder.Add(isFolder);
                isFolder = !isFolder;
            }
            if (count == 0)
                reader.ReadDd();
            return reader.IsAtEnd;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    internal static byte[] Encode(DirTreeFolder folder)
    {
        int count = folder.Values.Count;
        var buffer = new byte[2 + folder.Name.Length + PackedWriter.MaxDqLength + 2 * PackedWriter.MaxDdLength + count * (PackedWriter.MaxDqLength + PackedWriter.MaxDdLength) + PackedWriter.MaxDdLength];
        buffer[0] = Version;
        folder.Name.CopyTo(buffer.AsSpan(1));
        var writer = new PackedWriter(buffer.AsSpan(2 + folder.Name.Length));
        writer.WriteDq(folder.Parent);
        writer.WriteDd(folder.Flags);
        writer.WriteDd((uint)count);
        ulong previous = 0;
        foreach (ulong value in folder.Values)
        {
            writer.WriteDq(value - previous);
            previous = value;
        }
        bool isFolder = true;
        int at = 0;
        do
        {
            int run = 0;
            while (at < count && folder.IsFolder[at] == isFolder)
            {
                run++;
                at++;
            }
            writer.WriteDd((uint)run);
            isFolder = !isFolder;
        }
        while (at < count);
        return buffer.AsSpan(0, 2 + folder.Name.Length + writer.Position).ToArray();
    }
}
