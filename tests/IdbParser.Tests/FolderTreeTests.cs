using IdbParser.Database;
using IdbParser.Netnodes;

namespace IdbParser.Tests;

/// <summary>Folder trees (`$ dirtree/*`): records decode and encode back to the same bytes.</summary>
public class FolderTreeTests
{
    [Test]
    [MethodDataSource(typeof(Samples), nameof(Samples.All))]
    public async Task FoldersEncodeToStoredBytes(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        var store = idb.Netnodes;
        var trees = new List<ulong>();
        foreach (var record in store.EnumerateNames())
        {
            if (record.Name.StartsWith("$ dirtree/"u8))
                trees.Add(record.Id);
        }
        foreach (ulong id in trees)
        {
            var node = store.GetNode(id);
            await Assert.That(FolderTree.TryLoad(node, out var tree)).IsTrue();
            foreach (var folder in tree.Folders)
            {
                byte[] stored = node.GetBlob(folder.Index * FolderTree.FolderStride, NetnodeTag.Sup);
                await Assert.That(FolderTree.Encode(folder, store.WordSize).AsSpan().SequenceEqual(stored)).IsTrue();
            }
        }
    }

    [Test]
    public async Task NameEditsKeepUserFolders()
    {
        // np_u-dt: IDA 9.3 put 0x140001260 and 0x140002738 in /A, 0x140000000 in /A/B.
        using var idb = IdbFile.Open(Samples.Get("np_u-dt.i64"));
        idb.Names.SetName(0x140001260, "MyEnableCallback");
        idb.Names.DeleteName(0x140002738);
        idb.Names.SetName(0x140000340, "plain_label");
        await Assert.That(GetFolderNames(idb, 0x140001260)).IsEqualTo("/,A");
        await Assert.That(GetFolderNames(idb, 0x140002738)).IsEqualTo("");
        await Assert.That(GetFolderNames(idb, 0x140000340)).IsEqualTo("/");
        await Assert.That(GetFolderNames(idb, 0x140000000)).IsEqualTo("B");
        await Assert.That(GetFolderCount(idb)).IsEqualTo(4);
    }

    [Test]
    [MethodDataSource(typeof(Samples), nameof(Samples.All))]
    public async Task SortedFoldersHaveAscendingInodes(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        foreach (var view in Enum.GetValues<FolderView>())
        {
            if (!idb.TryGetFolderTree(view, out var tree))
                continue;
            foreach (var folder in tree.Folders.Where(folder => (folder.Flags & 4) != 0))
            {
                var inodes = folder.Values.Where((_, i) => !folder.IsFolder[i]).ToList();
                await Assert.That(inodes.Zip(inodes.Skip(1)).All(pair => pair.First < pair.Second)).IsTrue();
            }
        }
    }

    [Test]
    public async Task EditsKeepUserFoldersInVersion0Records()
    {
        // ComRAT-Orchestrator (IDA 7.5): version 0 records, unsorted, with user function folders.
        using var idb = IdbFile.Open(Samples.Get("ComRAT-Orchestrator.i64"));
        idb.TryGetFolderTree(FolderView.Functions, out var tree);
        await Assert.That(GetPaths(tree, 0x180016AC0)).IsEqualTo("/Third-Party/fat_io_lib");
        string listFolder = GetPaths(tree, 0x180017BD0);
        int folderCount = tree.Folders.Count;

        idb.Functions.DeleteFunction(0x180016AC0);
        idb.TryGetFolderTree(FolderView.Functions, out tree);
        await Assert.That(GetPaths(tree, 0x180016AC0)).IsEqualTo("");
        await Assert.That(tree.Folders.Count).IsEqualTo(folderCount);
        tree.TryGetFolder(3, out var changed);
        await Assert.That(changed.Version).IsEqualTo((byte)1);
        await Assert.That(changed.Flags).IsEqualTo(0u);

        // IDA drops a deleted function from its folder only on save, so one created again at the
        // same start stays there and is also appended to the root.
        idb.Functions.DeleteFunction(0x180017BD0);
        idb.Functions.CreateFunction(0x180017BD0, 0x180017C38, (FunctionFlags)0x5400);
        idb.TryGetFolderTree(FolderView.Functions, out tree);
        await Assert.That(GetPaths(tree, 0x180017BD0)).IsEqualTo("/," + listFolder);
        await Assert.That(tree.Root.Values[^1]).IsEqualTo(0x180017BD0ul);

        // A name deleted and set again keeps its place; the record is written back as stored.
        idb.Netnodes.TryGetNode("$ dirtree/names", out var node);
        byte[] stored = node.GetBlob(0, NetnodeTag.Sup);
        idb.Names.DeleteName(0x180016AC0);
        idb.Names.SetName(0x180016AC0, "fatfs_init_again");
        await Assert.That(node.GetBlob(0, NetnodeTag.Sup).AsSpan().SequenceEqual(stored)).IsTrue();
    }

    [Test]
    public async Task NewEntriesGoToTheEndOfUnsortedFolders()
    {
        // kernel32-v7.6.idb: 32-bit records (dd values), flags 0; IDA 9.3 appends (I:kernel32 t1 e3).
        using var idb = IdbFile.Open(Samples.Get("kernel32-v7.6.idb"));
        idb.Names.SetName(0x68901AED, "my_label");
        idb.TryGetFolderTree(FolderView.Names, out var tree);
        await Assert.That(tree.Root.Values[^1]).IsEqualTo(0x68901AEDul);
    }

    private static string GetPaths(FolderTree tree, ulong inode) =>
        string.Join(",", tree.FindFolders(inode).Select(tree.GetPath).Order(StringComparer.Ordinal));

    private static string GetFolderNames(IdbFile idb, ulong ea)
    {
        idb.Netnodes.TryGetNode("$ dirtree/names", out var node);
        FolderTree.TryLoad(node, out var tree);
        return string.Join(",", tree.FindFolders(ea).Select(folder => folder.Index == 0 ? "/" : folder.Name).Order(StringComparer.Ordinal));
    }

    private static int GetFolderCount(IdbFile idb)
    {
        idb.Netnodes.TryGetNode("$ dirtree/names", out var node);
        FolderTree.TryLoad(node, out var tree);
        return tree.Folders.Count;
    }
}
