using IdbParser.Database;

namespace IdbParser.Tests;

/// <summary>Typed name and comment edits: tables see them at once, and a saved copy holds them in ID0, ID1, NAM.</summary>
public class EditTests
{
    private const string LongPrefix = "edit_long_";

    public static IEnumerable<string> EditSamples() =>
    [
        Samples.NotepadZstd, Samples.CtData, Samples.M507Snapshot, "np_u.exe.i64", "Devil4.v910z.i64", "Devil4.elf.i64",
        "kernel32-v6.5.i64", "kernel32-v6.5.idb",
    ];

    [Test]
    [MethodDataSource(nameof(EditSamples))]
    public async Task EditsShowBeforeAndAfterSave(string name)
    {
        string path = Samples.Get(name);
        using var folder = new TempFolder();
        string output = Path.Combine(folder.Path, "edited" + Path.GetExtension(path));
        Plan plan;
        using (var idb = IdbFile.Open(path))
        {
            // Tables and info loaded before the edits must see them.
            var names = idb.Names;
            var comments = idb.Comments;
            var flags = idb.Flags;
            var functions = idb.Functions;
            _ = idb.Info;
            plan = Plan.Pick(idb);
            plan.Apply(idb);
            await plan.Check(idb, names, comments, flags, functions, stored: null);
            IdbWriter.Write(idb, output);
            string asyncOutput = Path.Combine(folder.Path, "async" + Path.GetExtension(path));
            await IdbWriter.WriteAsync(idb, asyncOutput);
            await Assert.That(File.ReadAllBytes(asyncOutput).AsSpan().SequenceEqual(File.ReadAllBytes(output))).IsTrue();
        }
        using (var stored = IdbFile.Open(path))
        using (var edited = IdbFile.Open(output))
        {
            foreach (var result in edited.VerifyChecksums())
                await Assert.That(result.Status).IsEqualTo(ChecksumStatus.Match);
            await plan.Check(edited, edited.Names, edited.Comments, edited.Flags, edited.Functions, stored);
            bool hadTree = stored.Netnodes.TryGetNode("$ dirtree/names", out _);
            bool readable = stored.Info.DatabaseVersion >= DirTree.FirstVersion;
            await Assert.That(edited.Netnodes.TryGetNode("$ dirtree/names", out _)).IsEqualTo(hadTree && readable);
            if (hadTree && readable)
                await Assert.That(plan.IsNameTreeUpdated(edited)).IsTrue();
        }
    }

    [Test]
    public async Task NameErrorsLeaveNoChange()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var names = idb.Names;
        var listed = new List<ulong>();
        foreach (ulong ea in names.EnumerateAddresses())
        {
            listed.Add(ea);
            if (listed.Count == 2)
                break;
        }
        string first = names.GetName(listed[0])!;
        await Assert.That(() => names.SetName(listed[1], first)).Throws<InvalidOperationException>();
        await Assert.That(() => names.SetName(listed[1], "")).Throws<ArgumentException>();
        await Assert.That(() => names.SetName(ulong.MaxValue - 1, "nowhere")).Throws<InvalidOperationException>();
        await Assert.That(() => idb.Comments.SetComment(listed[1], new string('x', 1024), false)).Throws<ArgumentException>();
        await Assert.That(idb.Id0.Overlay is null or { Count: 0 }).IsTrue();
        await Assert.That(idb.HasEdits(SectionKind.Id1) || idb.HasEdits(SectionKind.Nam)).IsFalse();

        names.SetName(listed[0], first);
        await Assert.That(names.Count).IsEqualTo(idb.Names.Count);
        await Assert.That(names.DeleteName(listed[0])).IsTrue();
        await Assert.That(names.DeleteName(listed[0])).IsFalse();
        await Assert.That(names.IsListed(listed[0])).IsFalse();
        names.SetName(listed[0], first);
        await Assert.That(names.IsListed(listed[0])).IsTrue();
        await Assert.That(names.GetName(listed[0])).IsEqualTo(first);
    }

    [Test]
    public async Task RenamingAnUnlistedNameListsIt()
    {
        // np_u: ADVAPI32.dll_dint has a name but no NAM entry (IDA SN_NOLIST); IDA's set_name lists it.
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        const ulong Ea = 0x1400304C0;
        await Assert.That(idb.Names.GetName(Ea)).IsEqualTo("ADVAPI32.dll_dint");
        await Assert.That(idb.Names.IsListed(Ea)).IsFalse();
        long count = idb.Names.Count;
        idb.Names.SetName(Ea, "MyDint");
        await Assert.That(idb.Names.IsListed(Ea)).IsTrue();
        await Assert.That(idb.Names.Count).IsEqualTo(count + 1);
        await Assert.That(idb.Names.TryGetAddress("MyDint", out ulong ea) && ea == Ea).IsTrue();
        await Assert.That(idb.Names.TryGetAddress("ADVAPI32.dll_dint", out _)).IsFalse();
    }

    [Test]
    [Arguments("kernel32-v6.5.i64", false)]
    [Arguments("np_u.exe.i64", true)]
    public async Task LongNamesUseTheNetDescNode(string sample, bool hadNetDesc)
    {
        // IDA 9 adds `$ NET DESC` with a new long name node to a database that lacks it.
        using var idb = IdbFile.Open(Samples.Get(sample));
        var store = idb.Netnodes;
        await Assert.That(store.Tree.ContainsKey("$ NET DESC"u8)).IsEqualTo(hadNetDesc);
        ulong ea = 0;
        foreach (ulong listed in idb.Names.EnumerateAddresses())
        {
            ea = listed;
            break;
        }
        string longName = LongPrefix + new string('y', 600);
        idb.Names.SetName(ea, longName);
        await Assert.That(idb.Names.GetName(ea)).IsEqualTo(longName);
        await Assert.That(idb.Names.TryGetAddress(longName, out ulong found) && found == ea).IsTrue();

        var desc = ReadNetDesc(store);
        await Assert.That(desc.MaxNodeMatches).IsTrue();
        await Assert.That(desc.LongNameNode).IsEqualTo(hadNetDesc ? 0xFF00_0000_0000_0000 : desc.MaxNode);
        store.CreateNode();
        await Assert.That(ReadNetDesc(store).MaxNodeMatches).IsTrue();
    }

    private static (ulong LongNameNode, ulong MaxNode, bool MaxNodeMatches) ReadNetDesc(Netnodes.NetnodeStore store)
    {
        if (!store.Tree.TryGetValue("$ NET DESC"u8, out var desc) || !store.Tree.TryGetValue("$ MAX NODE"u8, out var maxNode))
            return (0, 0, false);
        return (BitConverter.ToUInt64(desc[16..24]), BitConverter.ToUInt64(maxNode), desc[24..32].SequenceEqual(maxNode));
    }

    [Test]
    public async Task TablesFindNodesCreatedOrDeletedLater()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.NotepadZstd));
        var entries = idb.EntryPoints;
        var info = idb.Info;
        await Assert.That(entries.IsPresent).IsTrue();
        idb.Netnodes.TryGetNode("$ entry points", out var node);
        node.Delete();
        await Assert.That(entries.IsPresent).IsFalse();
        idb.Netnodes.CreateNode("$ entry points");
        await Assert.That(entries.IsPresent).IsTrue();

        idb.Netnodes.GetNode(info.RootNodeId).SetValue("C:\\edited.exe"u8);
        await Assert.That(idb.Info.InputPath).IsEqualTo("C:\\edited.exe");
    }

    /// <summary>Addresses chosen from the sample and the edits made at them.</summary>
    private sealed class Plan
    {
        private ulong plain;
        private ulong dummy;
        private ulong renamed;
        private ulong deleted;
        private ulong commented;
        private ulong function;
        private uint deletedFlags;
        private string longName = "";

        public static Plan Pick(IdbFile idb)
        {
            var plan = new Plan();
            var flags = idb.Flags;
            var names = idb.Names;
            var comments = idb.Comments;
            bool havePlain = false, haveDummy = false, haveCommented = false;
            foreach (var range in flags.Ranges)
            {
                var words = flags.GetFlags(range);
                for (int i = 0; i < words.Length && !(havePlain && haveDummy && haveCommented); i++)
                {
                    uint f = words[i];
                    ulong ea = range.Start + (ulong)i;
                    if (!ByteFlags.IsHead(f))
                        continue;
                    if (!havePlain && (f & 0xE800) == 0 && !names.TryGetName(ea, out _))
                        (plan.plain, havePlain) = (ea, true);
                    else if (!haveDummy && (f & 0xC000) == ByteFlags.HasDummyName && (f & ByteFlags.HasXrefs) != 0)
                        (plan.dummy, haveDummy) = (ea, true);
                    else if (!haveCommented && comments.TryGetComment(ea, false, out _) && !comments.TryGetComment(ea, true, out _)
                        && ea != plan.plain && ea != plan.dummy)
                        (plan.commented, haveCommented) = (ea, true);
                }
            }
            if (!havePlain || !haveDummy)
                throw new InvalidOperationException("sample lacks a plain or dummy-named head");
            int n = 0;
            foreach (ulong ea in names.EnumerateAddresses())
            {
                if (!flags.TryGetFlags(ea, out uint f) || !ByteFlags.IsHead(f) || ea == plan.commented)
                    continue;
                if (n++ == 0)
                {
                    plan.renamed = ea;
                }
                else
                {
                    plan.deleted = ea;
                    plan.deletedFlags = f;
                    break;
                }
            }
            foreach (var chunk in idb.Functions)
            {
                plan.function = chunk.Start;
                break;
            }
            plan.longName = LongPrefix + plan.dummy.ToString("X") + new string('x', 600);
            if (!haveCommented)
                plan.commented = plan.plain;
            return plan;
        }

        public void Apply(IdbFile idb)
        {
            idb.Names.SetName(plain, $"edit_plain_{plain:X}");
            idb.Names.SetName(dummy, longName);
            idb.Names.SetName(renamed, "edit_renamed");
            idb.Names.DeleteName(deleted);
            idb.Comments.SetComment(plain, "regular \u00e9", false);
            idb.Comments.SetComment(plain, "repeatable", true);
            idb.Comments.SetExtraLines(plain, false, ["before 1", "before 2"]);
            idb.Comments.SetExtraLines(plain, true, ["after"]);
            if (commented != plain)
                idb.Comments.SetComment(commented, null, false);
            if (function != 0)
                idb.Functions.SetComment(function, "function\nsecond line", false);
        }

        /// <summary>Set names are in the root folder, the deleted one is in no folder.</summary>
        public bool IsNameTreeUpdated(IdbFile idb)
        {
            idb.Netnodes.TryGetNode("$ dirtree/names", out var node);
            if (!DirTree.TryLoad(node, out var tree))
                return false;
            bool InRoot(ulong ea) => tree.FindFolders(ea).Any(folder => folder.Index == 0);
            return InRoot(plain) && InRoot(dummy) && InRoot(renamed) && tree.FindFolders(deleted).Count == 0;
        }

        public async Task Check(IdbFile idb, NameTable names, CommentTable comments, FlagTable flags, FunctionTable functions, IdbFile? stored)
        {
            await Assert.That(names.GetName(plain)).IsEqualTo($"edit_plain_{plain:X}");
            await Assert.That(names.GetName(dummy)).IsEqualTo(longName);
            await Assert.That(names.GetName(renamed)).IsEqualTo("edit_renamed");
            await Assert.That(names.GetName(deleted)).IsNull();
            await Assert.That(names.TryGetAddress("edit_renamed", out ulong ea) && ea == renamed).IsTrue();
            await Assert.That(names.IsListed(plain) && names.IsListed(dummy) && names.IsListed(renamed)).IsTrue();
            await Assert.That(names.IsListed(deleted)).IsFalse();

            uint plainFlags = flags.GetFlags(plain);
            uint all = ByteFlags.HasName | ByteFlags.HasComment | ByteFlags.HasExtraLines;
            await Assert.That(plainFlags & (all | ByteFlags.HasDummyName)).IsEqualTo(all);
            await Assert.That(flags.GetFlags(dummy) & 0xC000).IsEqualTo(ByteFlags.HasName);
            bool dummyAfterDelete = (deletedFlags & ByteFlags.HasXrefs) != 0
                || (ByteFlags.IsCode(deletedFlags) && (deletedFlags & ByteFlags.FunctionStart) != 0);
            await Assert.That(flags.GetFlags(deleted) & 0xC000).IsEqualTo(dummyAfterDelete ? ByteFlags.HasDummyName : 0u);
            await Assert.That(GetRangeWord(flags, plain)).IsEqualTo(plainFlags);

            await Assert.That(comments.GetComment(plain, false)).IsEqualTo("regular \u00e9");
            await Assert.That(comments.GetComment(plain, true)).IsEqualTo("repeatable");
            await Assert.That(comments.GetExtraLines(plain, false).SequenceEqual(["before 1", "before 2"])).IsTrue();
            await Assert.That(comments.GetExtraLines(plain, true).SequenceEqual(["after"])).IsTrue();
            if (commented != plain)
            {
                await Assert.That(comments.GetComment(commented, false)).IsNull();
                await Assert.That(flags.GetFlags(commented) & ByteFlags.HasComment).IsEqualTo(0u);
            }
            if (function != 0)
                await Assert.That(functions.GetComment(function, false)).IsEqualTo("function\nsecond line");
            int found = 0;
            foreach (var record in comments)
            {
                if (record.Address == plain)
                    found++;
            }
            await Assert.That(found).IsEqualTo(5);

            // NAM: ascending, every entry named, count matches.
            long count = 0;
            ulong previous = 0;
            bool ordered = true, allNamed = true;
            foreach (ulong address in names.EnumerateAddresses())
            {
                ordered &= count == 0 || address > previous;
                allNamed &= names.TryGetName(address, out _);
                previous = address;
                count++;
            }
            await Assert.That(ordered && allNamed).IsTrue();
            await Assert.That(count).IsEqualTo(names.Count);

            if (stored is not null)
                await CheckUnchanged(stored, idb);
        }

        private static int CountChangedWords(FlagTable stored, FlagTable edited, ulong[] touched)
        {
            int changed = 0;
            foreach (var range in stored.Ranges)
            {
                var before = stored.GetFlags(range);
                var after = edited.GetFlags(range);
                for (int i = 0; i < before.Length; i++)
                {
                    if (before[i] != after[i] && !touched.Contains(range.Start + (ulong)i))
                        changed++;
                }
            }
            return changed;
        }

        private static uint? GetRangeWord(FlagTable flags, ulong ea)
        {
            foreach (var range in flags.Ranges)
            {
                if (ea >= range.Start && ea < range.End)
                    return flags.GetFlags(range)[(int)(ea - range.Start)];
            }
            return null;
        }

        // Every flag word outside the edited addresses is unchanged; NAM differs by the edits only.
        private async Task CheckUnchanged(IdbFile stored, IdbFile edited)
        {
            ulong[] touched = [plain, dummy, renamed, deleted, commented];
            await Assert.That(CountChangedWords(stored.Flags, edited.Flags, touched)).IsEqualTo(0);
            var expected = new SortedSet<ulong>();
            foreach (ulong a in stored.Names.EnumerateAddresses())
                expected.Add(a);
            expected.Remove(deleted);
            expected.UnionWith([plain, dummy, renamed]);
            var actual = new List<ulong>();
            foreach (ulong a in edited.Names.EnumerateAddresses())
                actual.Add(a);
            await Assert.That(actual.SequenceEqual(expected)).IsTrue();
        }
    }

    private sealed class TempFolder : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("idbparser-edit-").FullName;

        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}
