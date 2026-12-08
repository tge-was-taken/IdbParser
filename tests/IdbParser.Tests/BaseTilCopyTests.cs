using System.Text;
using IdbParser.Netnodes;
using IdbParser.Til;

namespace IdbParser.Tests;

/// <summary>
/// Local type edits on np_u that name types of its base TIL mssdk64_win7. Expected orders, bytes and node
/// ids are what IDA 9.3 stored for the same edits (ground truth runs ida-validate/t2).
/// </summary>
public class BaseTilCopyTests
{
    private static readonly string IdaTilFolder =
        Environment.GetEnvironmentVariable("IDBPARSER_IDA_TIL") ?? "/mnt/c/Program Files/IDA Professional 9.3/til";

    private static string Hex(string text) => Convert.ToHexString(Encoding.ASCII.GetBytes(text));

    // typedef NAME edited;
    private static string Typedef(string name) => $"3D{name.Length + 1:X2}{Hex(name)}";

    private static IdbFile Edit(params (uint Ordinal, string Name, string Type, string Fields)[] edits)
    {
        if (!Directory.Exists(IdaTilFolder))
            Skip.Test($"{IdaTilFolder} not found");
        string output = Path.Combine(Path.GetTempPath(), $"basetil-{Guid.NewGuid():N}.i64");
        try
        {
            using (var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"), new IdbOpenOptions { TilDirectory = IdaTilFolder }))
            {
                foreach (var (ordinal, name, type, fields) in edits)
                {
                    var decoded = idb.LocalTypes!.Decode(Convert.FromHexString(type), Convert.FromHexString(fields), []);
                    if (ordinal == 0)
                        idb.Types.Add(name, decoded);
                    else
                        idb.Types.Replace(ordinal, name, decoded);
                }
                IdbWriter.Write(idb, output);
            }
            return IdbFile.Open(output);
        }
        finally
        {
            File.Delete(output);
        }
    }

    // Name and ordinal of the bucket entries from the first new ordinal (375) on.
    private static string GetNewEntries(IdbFile idb)
    {
        var til = idb.LocalTypes!;
        var list = new List<string>();
        for (int i = 0; i < til.Types.Count; i++)
        {
            if (til.Types[i].Ordinal >= 375)
                list.Add($"{til.Types[i].Ordinal} {til.Types[i].GetName()}");
        }
        return string.Join(", ", list);
    }

    private static string GetType(IdbFile idb, string name)
    {
        var til = idb.LocalTypes!;
        int index = til.Types.IndexOf(name);
        return index < 0 ? "" : Convert.ToHexString(til.Types[index].TypeString);
    }

    private static ulong GetNode(IdbFile idb, string name) => idb.Netnodes.TryGetNodeId(name, out ulong id) ? id & 0xFFFF : 0;

    [Test]
    public async Task CopiesKeepNamesInTheEditedTypeAndOrdinalsInTheCopies()
    {
        // b1: an early root copy (MEMORYSTATUSEX) leaves the copies after it at the end of the bucket.
        using var idb = Edit((0, "t2a", Typedef("MEMORYSTATUSEX"), ""), (0, "t2b", "0A" + Typedef("SYSTEM_INFO"), ""));
        await Assert.That(GetNewEntries(idb)).IsEqualTo(string.Join(", ", (string[])["375 t2a", "376 MEMORYSTATUSEX", "379 t2b", "378 DWORDLONG", "377 _MEMORYSTATUSEX"]));
        await Assert.That(GetType(idb, "t2a")).IsEqualTo(Typedef("MEMORYSTATUSEX"));
        await Assert.That(GetType(idb, "MEMORYSTATUSEX")).IsEqualTo("0D0104238579");
        await Assert.That(GetType(idb, "DWORDLONG")).IsEqualTo("3D03235B");
        await Assert.That(GetType(idb, "SYSTEM_INFO")).IsEqualTo("");
        await Assert.That(GetNode(idb, "$$ DWORDLONG")).IsEqualTo(0xF83UL);
        await Assert.That(GetNode(idb, "$$ _MEMORYSTATUSEX.dwLength")).IsEqualTo(0xF84UL);
        await Assert.That(GetNode(idb, "$$ t2b")).IsEqualTo(0xF8DUL);
    }

    [Test]
    public async Task AnEditThatCopiesFixesDeferredCopiesInPlace()
    {
        // d1
        using var idb = Edit((0, "t2a", Typedef("MEMORYSTATUSEX"), ""), (0, "t3a", Typedef("SINGLE_LIST_ENTRY"), ""));
        await Assert.That(GetNewEntries(idb)).IsEqualTo(string.Join(", ", (string[])["375 t2a", "376 MEMORYSTATUSEX", "378 DWORDLONG", "377 _MEMORYSTATUSEX", "379 t3a", "381 _SINGLE_LIST_ENTRY", "380 SINGLE_LIST_ENTRY"]));
        // The copy's pointer to itself is by ordinal.
        await Assert.That(GetType(idb, "_SINGLE_LIST_ENTRY")).IsEqualTo("0D090A0D010423857D");
    }

    [Test]
    public async Task MembersCopyWhatTheyNameByValueAndCopiesCopyEverything()
    {
        // b3: arrays and typedefs to pointers copy; pointers and function arguments in the edited type do not.
        using var idb = Edit(
            (0, "t3a", Typedef("SINGLE_LIST_ENTRY"), ""),
            (0, "t3b", "0D111B03" + Typedef("COORD") + Typedef("LPOVERLAPPED"), "0263026F"),
            (0, "t3c", "0C51" + Typedef("BOOL") + "02" + Typedef("SMALL_RECT"), "0263"),
            (0, "t3d", Typedef("COMPUTER_NAME_FORMAT"), ""),
            (0, "t3e", "0D090A" + Typedef("CONSOLE_CURSOR_INFO"), "0270"));
        const string Union = "_OVERLAPPED::$742A73540840F318F86F9CEE3D494648";
        const string Struct = Union + "::$9BFE693EDA487769FDABADE5E43394F7";
        await Assert.That(GetNewEntries(idb)).IsEqualTo(string.Join(", ", (string[])[
            "375 t3a", "377 _SINGLE_LIST_ENTRY", "376 SINGLE_LIST_ENTRY", "378 t3b", "380 _COORD", "379 COORD", "382 _OVERLAPPED",
            "384 " + Struct, "383 " + Union, "381 LPOVERLAPPED", "385 t3c", "386 t3d", "388 _COMPUTER_NAME_FORMAT",
            "387 COMPUTER_NAME_FORMAT", "389 t3e",
        ]));
        await Assert.That(GetType(idb, "t3c")).IsEqualTo("0C513D0423816F02" + Typedef("SMALL_RECT"));
        await Assert.That(GetType(idb, "_OVERLAPPED")).IsEqualTo("0D213D0323683D0323681D010423857F3D032367");
        await Assert.That(idb.LocalTypes!.Symbols.Count).IsEqualTo(62);

        await Assert.That(GetNode(idb, "$$ t3b.c")).IsEqualTo(0xF85UL);
        await Assert.That(GetNode(idb, "$$ " + Union)).IsEqualTo(0xF8DUL);
        await Assert.That(GetNode(idb, "$$ " + Union + ".anonymous_0")).IsEqualTo(0xF91UL);
        await Assert.That(GetNode(idb, "$$ _OVERLAPPED.anonymous_2")).IsEqualTo(0xF95UL);
        await Assert.That(GetNode(idb, "$$ t3e.p")).IsEqualTo(0xFA5UL);
        idb.Netnodes.TryGetNodeId("$$ " + Union, out ulong union);
        await Assert.That(idb.Netnodes.GetNode(union).TryGetSupval(0, out var anonymous, NetnodeTag.Alt) ? Convert.ToHexString(anonymous) : "").IsEqualTo("01");
        idb.Netnodes.TryGetNodeId("$$ _OVERLAPPED", out ulong overlapped);
        await Assert.That(idb.Netnodes.GetNode(overlapped).TryGetSupval(0, out _, NetnodeTag.Alt)).IsFalse();
    }

    [Test]
    public async Task EarlyCopiesPrecedeWhatTheyCopy()
    {
        // d3: the pointer to a function counts as by value; the function's return type is copied.
        using var idb = Edit((0, "d3", Typedef("EXCEPTION_REGISTRATION_RECORD"), ""));
        await Assert.That(GetNewEntries(idb)).IsEqualTo(string.Join(", ", (string[])[
            "375 d3", "376 EXCEPTION_REGISTRATION_RECORD", "378 PEXCEPTION_ROUTINE", "381 _EXCEPTION_DISPOSITION",
            "380 EXCEPTION_DISPOSITION", "379 EXCEPTION_ROUTINE", "377 _EXCEPTION_REGISTRATION_RECORD",
        ]));
        await Assert.That(GetNode(idb, "$$ _EXCEPTION_REGISTRATION_RECORD.Next")).IsEqualTo(0xF8BUL);
    }

    [Test]
    public async Task ReplaceCopiesAfterTheNextOrdinal()
    {
        // d4
        using var idb = Edit((0, "d4", "07", ""), (375, "d4", Typedef("COORD"), ""));
        await Assert.That(GetNewEntries(idb)).IsEqualTo(string.Join(", ", (string[])["375 d4", "377 _COORD", "376 COORD"]));
        await Assert.That(idb.LocalTypes!.NextOrdinal).IsEqualTo(378U);
    }

    [Test]
    public async Task GivenBaseTilsAreSearched()
    {
        string path = Path.Combine(IdaTilFolder, "pc", "mssdk64_win7.til");
        if (!File.Exists(path))
            Skip.Test($"{path} not found");
        using var baseTil = TilFile.Open(path);
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"), new IdbOpenOptions { BaseTils = [baseTil] });
        var type = idb.LocalTypes!.Decode(Convert.FromHexString(Typedef("COORD")), [], []);
        await Assert.That(idb.Types.Add("x", type)).IsEqualTo(375U);
        await Assert.That(GetNewEntries(idb)).IsEqualTo("375 x, 377 _COORD, 376 COORD");
        // A name in no TIL stays by name and copies nothing.
        var missing = idb.LocalTypes!.Decode(Convert.FromHexString(Typedef("nosuch")), [], []);
        await Assert.That(idb.Types.Add("y", missing)).IsEqualTo(378U);
        await Assert.That(idb.LocalTypes!.NextOrdinal).IsEqualTo(379U);
    }

    [Test]
    public async Task MissingBaseTilIsReported()
    {
        string folder = Directory.CreateTempSubdirectory("basetil-").FullName;
        try
        {
            using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"), new IdbOpenOptions { TilDirectory = folder });
            var type = idb.LocalTypes!.Decode(Convert.FromHexString(Typedef("COORD")), [], []);
            await Assert.That(() => idb.Types.Add("x", type)).Throws<FileNotFoundException>();
        }
        finally
        {
            Directory.Delete(folder);
        }
    }
}
