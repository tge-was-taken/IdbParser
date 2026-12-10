using IdbParser.Database;
using IdbParser.Netnodes;
using IdbParser.Til;
using ArrayType = IdbParser.Til.ArrayType;

namespace IdbParser.Tests;

/// <summary>
/// Local type edits on np_u. Expected bytes, node ids and orders are what IDA 9.3 stored for the
/// same calls (ground truth runs ida-validate/t16 e1 to e8, e2b).
/// </summary>
public class LocalTypeEditTests
{
    private const uint NextOrdinal = 375;

    private static readonly BasicType Int = new(TypeKind.Integer, 0) { IsInt = true };
    private static readonly BasicType Char = new(TypeKind.Integer, 1) { IsChar = true };

    // The types IDA's parse_decl made for the declarations in the comments, and its serialized bytes.
    private static readonly (string Name, TilType Type, string Bytes, string Fields)[] Declared =
    [
        // struct t16s { int a; char b[3]; unsigned int f1 : 3; unsigned int f2 : 5; struct t16s *next; };
        ("t16s", new UdtType(false,
        [
            new UdtMember("a", Int),
            new UdtMember("b", new ArrayType(Char, 3)),
            new UdtMember("f1", new BitfieldType(3, true, 4)),
            new UdtMember("f2", new BitfieldType(5, true, 4)),
            new UdtMember("next", new PointerType(new ReferenceType(ReferenceKind.Struct, "t16s", 0))),
        ]), "0D29071B04322E082E0C0A0D010574313673", "02610262036631036632056E657874"),
        // union t16u { int i; float f; };
        ("t16u", new UdtType(true, [new UdtMember("i", Int), new UdtMember("f", new BasicType(TypeKind.Float, 4))]), "1D110709", "02690266"),
        // enum t16e { E0, E1 = 5, E2 };
        ("t16e", new EnumType([new EnumMember("E0", 0), new EnumMember("E1", 5), new EnumMember("E2", 6)]) { Bte = 0x80 }, "2D0480404541", "034530034531034532"),
        // typedef unsigned long long t16t;
        ("t16t", new BasicType(TypeKind.Integer, 8) { Sign = IntegerSign.Unsigned }, "25", ""),
        // typedef int __cdecl t16f(int a, char *b);
        ("t16f", new FunctionType(CallingConvention.Fastcall, Int, [new FunctionArg("a", Int), new FunctionArg("b", new PointerType(Char))]) { Cm = 0x70 },
            "0C700703070A32", "02610262"),
        // struct t16r { GUID g; _GUID *pg; };
        ("t16r", new UdtType(false,
        [
            new UdtMember("g", new ReferenceType(ReferenceKind.Typedef, null, 1)),
            new UdtMember("pg", new PointerType(new ReferenceType(ReferenceKind.Typedef, null, 2))),
        ]), "0D113D0323410A3D032342", "0267037067"),
    ];

    private static IdbFile Edit(Action<IdbFile> edit)
    {
        string output = Path.Combine(Path.GetTempPath(), $"ltype-{Guid.NewGuid():N}.i64");
        try
        {
            using (var idb = IdbFile.Open(Samples.Get("np_u.exe.i64")))
            {
                edit(idb);
                IdbWriter.Write(idb, output);
            }
            return IdbFile.Open(output);
        }
        finally
        {
            File.Delete(output);
        }
    }

    private static string GetEntry(TilFile til, uint ordinal)
    {
        int index = til.IndexOfOrdinal(ordinal);
        if (index < 0)
            return "";
        var entry = til.Types[index];
        return $"{entry.GetName()} {Convert.ToHexString(entry.TypeString)} {Convert.ToHexString(entry.FieldNames)}";
    }

    private static ulong GetNode(IdbFile idb, string name) => idb.Netnodes.TryGetNodeId(name, out ulong id) ? id : 0;

    private static string GetXref(IdbFile idb, ulong node, ulong index, NetnodeTag tag) =>
        idb.Netnodes.GetNode(node).TryGetSupval(index, out var value, tag) ? Convert.ToHexString(value) : "";

    private static List<ulong> GetRootFolder(IdbFile idb)
    {
        var node = idb.Netnodes.GetNode(GetNode(idb, "$ dirtree/tinfos"));
        FolderTree.TryLoad(node, out var tree);
        return [.. tree.Folders.First(f => f.Index == 0).Values];
    }

    [Test]
    public async Task ModelTypesEncodeAsIdaParsesTheirDeclarations()
    {
        foreach (var (name, type, bytes, fields) in Declared)
        {
            var encoded = TypeEncoder.Encode(type);
            await Assert.That(Convert.ToHexString(encoded.TypeString)).IsEqualTo(bytes).Because(name);
            await Assert.That(Convert.ToHexString(encoded.FieldNames)).IsEqualTo(fields).Because(name);
        }
    }

    [Test]
    public async Task AddDeclarationsStoresWhatIdaParsed()
    {
        // IDA stores __cdecl as __fastcall on x64; the parser keeps the written convention.
        const string text = """
            struct t16s { int a; char b[3]; unsigned int f1 : 3; unsigned int f2 : 5; struct t16s *next; };
            union t16u { int i; float f; };
            enum t16e { E0, E1 = 5, E2 };
            typedef unsigned long long t16t;
            typedef int __fastcall t16f(int a, char *b);
            struct t16r { GUID g; _GUID *pg; };
            """;
        uint[] ordinals = [];
        using var idb = Edit(db => ordinals = db.Types.AddDeclarations(text));
        await Assert.That(string.Join(",", ordinals)).IsEqualTo("375,376,377,378,379,380");
        var til = idb.LocalTypes!;
        for (int i = 0; i < Declared.Length; i++)
            await Assert.That(GetEntry(til, NextOrdinal + (uint)i)).IsEqualTo($"{Declared[i].Name} {Declared[i].Bytes} {Declared[i].Fields}");
        await Assert.That(GetNode(idb, "$$ t16r.pg")).IsEqualTo(0xFF00000000000F91UL);
    }

    [Test]
    public async Task AddDeclarationsRefersToLaterTypesByName()
    {
        // t16b is not added yet when t16a is, so t16a names it; t16b refers to t16a by ordinal.
        using var idb = Edit(db => db.Types.AddDeclarations("struct t16a { struct t16b *b; }; struct t16b { struct t16a *a; };"));
        var til = idb.LocalTypes!;
        await Assert.That(GetEntry(til, NextOrdinal)).IsEqualTo("t16a 0D090A0D010574313662 0262");
        await Assert.That(GetEntry(til, NextOrdinal + 1)).IsEqualTo("t16b 0D090A0D0104238577 0261");
    }

    [Test]
    public async Task AddAppendsTypesSymbolsTidNodesAndFolderEntries()
    {
        using var idb = Edit(db =>
        {
            foreach (var (name, type, _, _) in Declared)
                db.Types.Add(name, type);
        });
        var til = idb.LocalTypes!;
        await Assert.That(til.NextOrdinal).IsEqualTo(NextOrdinal + 6);
        for (int i = 0; i < Declared.Length; i++)
        {
            await Assert.That(GetEntry(til, NextOrdinal + (uint)i)).IsEqualTo($"{Declared[i].Name} {Declared[i].Bytes} {Declared[i].Fields}");
            await Assert.That(til.Types[til.Types.Count - Declared.Length + i].Ordinal).IsEqualTo(NextOrdinal + (ulong)i);
        }
        // Enum members become symbols: value as ordinal, typedef by name to the enum.
        var symbol = til.Symbols[til.Symbols.Count - 2];
        await Assert.That($"{symbol.GetName()} {symbol.Ordinal} {Convert.ToHexString(symbol.TypeString)}").IsEqualTo("E1 5 3D0574313665");
        // Tid nodes: the type, then its members, in order; a member of a named type has xrefs to its tid.
        await Assert.That(GetNode(idb, "$$ t16s")).IsEqualTo(0xFF00000000000F80UL);
        await Assert.That(GetNode(idb, "$$ t16s.next")).IsEqualTo(0xFF00000000000F85UL);
        await Assert.That(GetNode(idb, "$$ E2")).IsEqualTo(0xFF00000000000F8CUL);
        await Assert.That(GetNode(idb, "$$ t16r.pg")).IsEqualTo(0xFF00000000000F91UL);
        await Assert.That(GetXref(idb, 0xFF00000000000F90, 0xFF0000000000023F, NetnodeTag.DataXrefTo)).IsEqualTo("03");
        await Assert.That(GetXref(idb, 0xFF0000000000023F, 0xFF00000000000F90, NetnodeTag.DataXrefFrom)).IsEqualTo("03");
        await Assert.That(idb.Netnodes.GetNode(0xFF00000000000F91).EnumerateTag(NetnodeTag.DataXrefTo).MoveNext()).IsFalse();
        await Assert.That(string.Join(",", GetRootFolder(idb).TakeLast(6))).IsEqualTo("375,376,377,378,379,380");
        var printer = new TypePrinter(til);
        await Assert.That(printer.PrintDeclaration("t16u", til.GetType(til.IndexOfOrdinal(NextOrdinal + 1)), expandReference: true)).Contains("float f");
    }

    [Test]
    public async Task ReplaceKeepsMemberNodesByNameThenByOffset()
    {
        // ida-validate/t16 e7: {a, GUID b, c} -> {c, DWORD d, GUID b} keeps b and c; e2b: no names
        // match, so members at the old offsets 0 and 8 keep their nodes.
        using var idb = Edit(db =>
        {
            uint ordinal = db.Types.Add("t16s", db.LocalTypes!.Decode(Convert.FromHexString("0D19073D03234107"), Convert.FromHexString("026102620263"), []));
            db.Types.Replace(ordinal, "t16s", db.LocalTypes!.Decode(Convert.FromHexString("0D19073D0323453D032341"), Convert.FromHexString("026302640262"), []));
            db.Types.Replace(6, "_TraceLoggingMetadata_t", db.LocalTypes!.Decode(Convert.FromHexString("0D113D03234A3D03234A"), Convert.FromHexString("02780279"), []));
        });
        await Assert.That(GetNode(idb, "$$ t16s.b")).IsEqualTo(0xFF00000000000F82UL);
        await Assert.That(GetNode(idb, "$$ t16s.c")).IsEqualTo(0xFF00000000000F83UL);
        await Assert.That(GetNode(idb, "$$ t16s.d")).IsEqualTo(0xFF00000000000F84UL);
        await Assert.That(GetNode(idb, "$$ t16s.a")).IsEqualTo(0UL);
        await Assert.That(GetXref(idb, 0xFF00000000000F84, 0xFF00000000000247, NetnodeTag.DataXrefTo)).IsEqualTo("03");
        await Assert.That(GetNode(idb, "$$ _TraceLoggingMetadata_t.x")).IsEqualTo(0xFF0000000000024FUL);
        await Assert.That(GetNode(idb, "$$ _TraceLoggingMetadata_t.y")).IsEqualTo(0xFF00000000000253UL);
        await Assert.That(GetNode(idb, "$$ _TraceLoggingMetadata_t.Size")).IsEqualTo(0UL);
        await Assert.That(GetXref(idb, 0xFF0000000000024E, 0xFF00000000000251, NetnodeTag.DataXrefFrom)).IsEqualTo("");
        var til = idb.LocalTypes!;
        await Assert.That(til.Types[9].GetName()).IsEqualTo("_TraceLoggingMetadata_t");
        await Assert.That(GetEntry(til, 6)).IsEqualTo("_TraceLoggingMetadata_t 0D113D03234A3D03234A 02780279");
    }

    [Test]
    public async Task RenameDeleteAndAlias()
    {
        using var idb = Edit(db =>
        {
            uint e = db.Types.Add("t16e", Declared[2].Type);
            db.Types.Rename(e, "t16e2");
            uint s = db.Types.Add("t16s", Declared[0].Type);
            db.Types.Delete(s);
            db.Types.Delete(e);
            db.Types.Delete(0x14);
            db.Types.Rename(0x25, "t16list");
            db.Types.SetAlias(9, 7);
        });
        var til = idb.LocalTypes!;
        await Assert.That(til.NextOrdinal).IsEqualTo(NextOrdinal + 2);
        await Assert.That(til.IndexOfOrdinal(NextOrdinal)).IsEqualTo(-1);
        await Assert.That(til.Types.IndexOf("__TI_flags")).IsEqualTo(-1);
        await Assert.That(til.Symbols.Count).IsEqualTo(48);
        // A rename moves the entry to the end of the bucket and renames the tid nodes.
        await Assert.That(til.Types[til.Types.Count - 1].GetName()).IsEqualTo("t16list");
        await Assert.That(GetNode(idb, "$$ t16list.Blink")).IsEqualTo(0xFF00000000000AD0UL);
        // Releasing the last node handed out (t16s.next, 0xF89) steps `$ MAX NODE` back by one.
        await Assert.That(GetNode(idb, "$$ t16e2")).IsEqualTo(0UL);
        idb.Netnodes.Tree.TryGetValue("$ MAX NODE"u8, out var max);
        await Assert.That(Convert.ToHexString(max)).IsEqualTo("880F0000000000FF");
        // Alias: the source entry and tid node go, the pair is stored, the header gets TIL_ALI.
        await Assert.That(string.Join(",", til.Aliases.ToArray())).IsEqualTo("(9, 7)");
        await Assert.That(til.Header.Flags.HasFlag(TilFlags.Aliases)).IsTrue();
        await Assert.That(til.IndexOfOrdinal(9)).IsEqualTo(til.IndexOfOrdinal(7));
        await Assert.That(GetNode(idb, "$$ UINT8")).IsEqualTo(0UL);
        await Assert.That(GetXref(idb, 0xFF00000000000251, 0xFF0000000000024D, NetnodeTag.DataXrefTo)).IsEqualTo("");
        await Assert.That(GetRootFolder(idb)).Contains(9UL);
        await Assert.That(GetRootFolder(idb)).DoesNotContain(0x14UL);
        await Assert.That(idb.VerifyChecksums().All(c => c.Status != ChecksumStatus.Mismatch)).IsTrue();
    }

    [Test]
    public async Task EditsReferencedTypesAreRefused()
    {
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        var types = idb.Types;
        await Assert.That(() => types.Delete(5)).Throws<InvalidOperationException>();
        await Assert.That(() => types.Delete(0x13)).Throws<InvalidOperationException>();
        await Assert.That(() => types.Delete(2)).Throws<InvalidOperationException>();
        await Assert.That(() => types.Delete(999)).Throws<KeyNotFoundException>();
        // HINSTANCE__ is applied by name at 0x140000000.
        await Assert.That(() => types.Rename(types.GetOrdinal("HINSTANCE__"), "x")).Throws<InvalidOperationException>();
        await Assert.That(() => types.Add("DWORD", Int)).Throws<InvalidOperationException>();
        await Assert.That(() => types.Replace(9, "UINT8", Int)).Throws<InvalidOperationException>();
        types.SetAlias(9, 7);
        await Assert.That(() => types.Delete(7)).Throws<InvalidOperationException>();
        await Assert.That(() => types.SetAlias(9, 8)).Throws<InvalidOperationException>();
        await Assert.That(idb.LocalTypes!.Types.Count).IsEqualTo(373);
    }

    [Test]
    public async Task ByNameReferencesToLocalTypesAreStoredByOrdinal()
    {
        // ida-validate/t16 e9b: the new type's own name stays by name on add and becomes an ordinal
        // on replace; references through pointers, typedefs and function args all become ordinals.
        using var idb = Edit(db =>
        {
            var til = db.LocalTypes!;
            uint s = db.Types.Add("t16s", Declared[0].Type);
            db.Types.Add("t16y", til.Decode(Convert.FromHexString("0D310A0D0105743136730D0105743136733D05743136733D0644574F52440A3D0644574F524407"),
                Convert.FromHexString("026102620263026402650266"), []));
            db.Types.Add("t16t", new ReferenceType(ReferenceKind.Typedef, "t16s", 0));
            db.Types.Replace(s, "t16s", Declared[0].Type);
            db.Types.Add("t16v", new FunctionType(CallingConvention.Fastcall, Int,
                [new FunctionArg("a", Int), new FunctionArg("b", new PointerType(new ReferenceType(ReferenceKind.Typedef, "t16s", 0)))]) { Cm = 0x70 });
        });
        var result = idb.LocalTypes!;
        await Assert.That(GetEntry(result, NextOrdinal)).IsEqualTo("t16s 0D29071B04322E082E0C0A0D0104238577 02610262036631036632056E657874");
        await Assert.That(GetEntry(result, NextOrdinal + 1)).IsEqualTo("t16y 0D310A0D01042385770D01042385773D042385773D0323450A3D03234507 026102620263026402650266");
        await Assert.That(GetEntry(result, NextOrdinal + 2)).IsEqualTo("t16t 3D04238577 ");
        await Assert.That(GetEntry(result, NextOrdinal + 3)).IsEqualTo("t16v 0C700703070A3D04238577 02610262");
        // A typedef to a local type has an xref to its tid, as a member does.
        await Assert.That(GetNode(idb, "$$ t16t")).IsEqualTo(0xFF00000000000F8DUL);
        await Assert.That(GetXref(idb, 0xFF00000000000F8D, 0xFF00000000000F80, NetnodeTag.DataXrefTo)).IsEqualTo("03");
    }

    [Test]
    public async Task NamesOutsideTheLocalTypesAreRefused()
    {
        // IDA looks such names up in the base TILs and may import the type (e10: MSG).
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        var types = idb.Types;
        await Assert.That(() => types.Add("t16w", new UdtType(false, [new UdtMember("a", new ReferenceType(ReferenceKind.Typedef, "MSG", 0))])))
            .Throws<NotSupportedException>();
        // kernel32-v6.5 lists structs in `$ structs` that IDA converts into local types on load.
        using var old = IdbFile.Open(Samples.Get("kernel32-v6.5.i64"));
        await Assert.That(() => old.Types.Add("t16t", Int)).Throws<NotSupportedException>();
    }
}
