using IdbParser.Database;
using IdbParser.Netnodes;

namespace IdbParser.Tests;

/// <summary>Folder trees (`$ dirtree/*`): records decode and encode back to the same bytes.</summary>
public class DirTreeTests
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
            if (!DirTree.TryLoad(node, out var tree))
            {
                // Records without the flags field (IDA 7.6 and older) are not read.
                await Assert.That(idb.Info.DatabaseVersion < DirTree.FirstVersion).IsTrue();
                continue;
            }
            foreach (var folder in tree.Folders)
            {
                byte[] stored = node.GetBlob(folder.Index * DirTree.FolderStride, NetnodeTag.Sup);
                await Assert.That(DirTree.Encode(folder).AsSpan().SequenceEqual(stored)).IsTrue();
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

    private static string GetFolderNames(IdbFile idb, ulong ea)
    {
        idb.Netnodes.TryGetNode("$ dirtree/names", out var node);
        DirTree.TryLoad(node, out var tree);
        return string.Join(",", tree.FindFolders(ea).Select(folder => folder.Index == 0 ? "/" : System.Text.Encoding.UTF8.GetString(folder.Name)).Order(StringComparer.Ordinal));
    }

    private static int GetFolderCount(IdbFile idb)
    {
        idb.Netnodes.TryGetNode("$ dirtree/names", out var node);
        DirTree.TryLoad(node, out var tree);
        return tree.Folders.Count;
    }
}
