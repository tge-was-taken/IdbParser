using System.Globalization;
using IdbParser.Database;
using IdbParser.Til;

namespace IdbParser.Tests;

/// <summary>Address types, argument locations and switch info against IDA exports.</summary>
public class AddressInfoTests
{
    private static string GetGroundTruth(string sample, string file) =>
        Path.Combine(Samples.GroundTruthFolder, sample, file);

    private static string[][] ReadRows(string sample, string file)
    {
        string path = GetGroundTruth(sample, file);
        if (!File.Exists(path))
            Skip.Test($"{path} not found");
        return File.ReadLines(path).Select(line => line.Split('\t')).ToArray();
    }

    private static ulong ParseHex(string text) => ulong.Parse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static string GetSwitchRow(ulong ea, SwitchInfo s) => string.Join("\t",
        $"{ea:x}", $"{(uint)s.Flags | 0x800000:x}", $"{s.CaseCount}", $"{s.JumpTable:x}", $"{s.Values:x}",
        $"{s.DefaultJump:x}", $"{s.StartAddress:x}", $"{s.JumpCaseCount}", $"{s.IndirectLowCase}",
        $"{s.ElementBase:x}", $"{s.Register}", $"{s.RegisterDataType}", $"{s.Custom:x}", "2",
        $"{s.ExpressionAddress:x}", string.Join(",", s.Marks.Select(m => m.ToString("x"))), $"{s.ElementSize}", $"{s.Shift}");

    private static async Task CheckTypes(IdbFile idb, string[][] rows, ulong? skipEa)
    {
        int usercalls = 0;
        foreach (var row in rows)
        {
            ulong ea = ParseHex(row[0]);
            await Assert.That(idb.TryGetAddressType(ea, out var type)).IsTrue();
            await Assert.That(idb.GetAddressType(ea)).IsNotNull();

            await Assert.That(idb.TryGetAddressTypeBytes(ea, out var bytes, out var names)).IsTrue();
            var encoded = TypeEncoder.Encode(type);
            await Assert.That(encoded.TypeString.SequenceEqual(bytes)).IsTrue();
            await Assert.That(encoded.FieldNames.SequenceEqual(names)).IsTrue();

            if (row[2].Length > 0 && ea != skipEa)
            {
                usercalls++;
                await Assert.That(idb.PrintAddressType(ea)).IsEqualTo(row[1] + ";");
            }
        }
        await Assert.That(usercalls).IsGreaterThan(0);
    }

    private static async Task CheckSwitches(IdbFile idb, string[][] rows)
    {
        foreach (var row in rows)
        {
            ulong ea = ParseHex(row[0]);
            await Assert.That(idb.TryGetSwitchInfo(ea, out var info)).IsTrue();
            await Assert.That(GetSwitchRow(ea, info)).IsEqualTo(string.Join("\t", row));
        }
    }

    [Test]
    public async Task UsercallSampleTypesDecodeAndReencode()
    {
        var rows = ReadRows("np_u-loc", "types.tsv");
        using var idb = IdbFile.Open(Samples.Get("np_u-loc.i64"));
        await CheckTypes(idb, rows, 0x140001bc8);
    }

    [Test]
    public async Task UsercallSampleSwitchesMatch()
    {
        var rows = ReadRows("np_u-loc", "switches.tsv");
        using var idb = IdbFile.Open(Samples.Get("np_u-loc.i64"));
        await CheckSwitches(idb, rows);
    }

    [Test]
    public async Task UsercallSampleRegisters()
    {
        using var idb = IdbFile.Open(Samples.Get("np_u-loc.i64"));
        await Assert.That(idb.Registers.Set).IsEqualTo(RegisterSet.X86);
        await Assert.That(idb.Registers.GetName(0, 4)).IsEqualTo("eax");
        await Assert.That(idb.Registers.GetName(0, 8)).IsEqualTo("rax");
    }

    [Test]
    public async Task UntypedAddressHasNoType()
    {
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        await Assert.That(idb.TryGetAddressType(0xFFFFFF0, out _)).IsFalse();
        await Assert.That(idb.GetAddressType(0xFFFFFF0)).IsNull();
        await Assert.That(idb.PrintAddressType(0xFFFFFF0)).IsNull();
        await Assert.That(idb.TryGetAddressTypeBytes(0xFFFFFF0, out _, out _)).IsFalse();
        await Assert.That(idb.TryGetSwitchInfo(0xFFFFFF0, out _)).IsFalse();
    }

    [Test]
    public async Task P5rTypesDecodeAndReencode()
    {
        string p5rMain = Samples.P5rMain;
        if (!File.Exists(p5rMain))
            Skip.Test($"{p5rMain} not found");
        var rows = ReadRows("p5r-main", "types.tsv");
        using var idb = IdbFile.Open(p5rMain);
        await CheckTypes(idb, rows, null);
        await Assert.That(rows.Count(row => row[2].Length > 0)).IsEqualTo(117);
    }

    [Test]
    public async Task P5rUsercallArgumentLocations()
    {
        string p5rMain = Samples.P5rMain;
        if (!File.Exists(p5rMain))
            Skip.Test($"{p5rMain} not found");
        using var idb = IdbFile.Open(p5rMain);
        await Assert.That(idb.PrintAddressType(0x10000, "btl_10000"))
            .IsEqualTo("__int64 __usercall btl_10000@<X0>(_BYTE *a1@<X0>, __int64 a2@<X8>);");
        var function = (FunctionType)idb.GetAddressType(0x10000)!;
        await Assert.That(function.Args[0].Location!.Value.Register).IsEqualTo(129);
        await Assert.That(function.Args[1].Location!.Value.Register).IsEqualTo(137);
    }

    [Test]
    public async Task P5rFunctionReturnTypeTakesNoFieldNames()
    {
        string p5rMain = Samples.P5rMain;
        if (!File.Exists(p5rMain))
            Skip.Test($"{p5rMain} not found");
        using var idb = IdbFile.Open(p5rMain);
        var function = (FunctionType)idb.GetAddressType(0x1002270)!;
        await Assert.That(string.Join(",", function.Args.Select(a => a.Name))).IsEqualTo("result,a2,a3");
        await Assert.That(idb.PrintAddressType(0x1002270, "f")).IsEqualTo(
            "__int64 (__fastcall **__fastcall f(__int64 (__fastcall **result)(gfdThJobArg0_10022B0_tag *), " +
            "__int64 (__fastcall *a2)(gfdThJobArg0_10022B0_tag *), float a3))(gfdThJobArg0_10022B0_tag *);");
        await Assert.That(idb.TryGetAddressTypeBytes(0x1002270, out _, out var names)).IsTrue();
        await Assert.That(TypeEncoder.Encode(function).FieldNames.SequenceEqual(names)).IsTrue();
    }

    [Test]
    public async Task P5rLongDoubleTakesCompilerSize()
    {
        string p5rMain = Samples.P5rMain;
        if (!File.Exists(p5rMain))
            Skip.Test($"{p5rMain} not found");
        using var idb = IdbFile.Open(p5rMain);
        var til = idb.LocalTypes!;
        await Assert.That(til.Header.SizeLongDouble).IsEqualTo(0);
        await Assert.That(idb.Info.Compiler!.Value.SizeLongDouble).IsEqualTo((byte)16);
        var function = (FunctionType)((PointerType)idb.GetAddressType(0x2208138)!).Target;
        await Assert.That(TypeLayout.GetSize(til, function.Args[2].Type)).IsEqualTo(16);
    }

    [Test]
    public async Task P5rNeonTypesAlignByName()
    {
        string p5rMain = Samples.P5rMain;
        if (!File.Exists(p5rMain))
            Skip.Test($"{p5rMain} not found");
        using var idb = IdbFile.Open(p5rMain);
        var til = idb.LocalTypes!;
        string[] quadNames =
        [
            "__n128", "int8x16_t", "int16x8_t", "int32x4_t", "int64x2_t", "uint8x16_t", "uint16x8_t", "uint32x4_t",
            "uint64x2_t", "poly8x16_t", "poly16x8_t", "float16x8_t", "float32x4_t", "float64x2_t", "poly128_t",
        ];
        var expected = quadNames.Select(name => (name, 16)).Append(("__n64", 8)).Append(("int8x8_t", 8));
        foreach (var (name, align) in expected)
        {
            var reference = new ReferenceType(ReferenceKind.Typedef, name, 0);
            await Assert.That(TypeLayout.GetAlignment(til, reference)).IsEqualTo(align);
            // Through the typedef chain to the union itself, as a caller laying out the UDT directly does.
            TilType type = reference;
            var owner = til;
            while (type is ReferenceType r && owner.TryResolve(r, out var next, out int index))
            {
                owner = next;
                type = owner.GetType(index);
            }
            await Assert.That(type).IsTypeOf<UdtType>();
            await Assert.That(TypeLayout.GetAlignment(owner, type)).IsEqualTo(align);
        }
    }

    [Test]
    public async Task P5rSwitchesMatch()
    {
        string p5rMain = Samples.P5rMain;
        if (!File.Exists(p5rMain))
            Skip.Test($"{p5rMain} not found");
        var rows = ReadRows("p5r-main", "switches.tsv");
        using var idb = IdbFile.Open(p5rMain);
        await CheckSwitches(idb, rows);
        await Assert.That(idb.TryGetSwitchInfo(0x2AF8, out var s)).IsTrue();
        await Assert.That(s.JumpTable).IsEqualTo(0x1535C70UL);
        await Assert.That(s.CaseCount).IsEqualTo(0x59);
        await Assert.That(s.ElementSize).IsEqualTo(2);
        await Assert.That(s.Shift).IsEqualTo(2);
        await Assert.That(s.Values).IsEqualTo(2UL);
        await Assert.That(s.ElementBase).IsEqualTo(0x2AFCUL);
        await Assert.That(s.Register).IsEqualTo(137);
    }

    [Test]
    public async Task SwitchInfoReadsStoredBytes()
    {
        var bytes = Convert.FromHexString("C084130059C1535C70000200B36C00AAD400000000AAFC008089020000020000062000FFFFFFFFFCFFFFFFFFFFFFFFFFFFECFFFFFFFFFF1000FFFFFFFFF8FFFFFFFFFFFFFFFFFFFCFFFFFFFFFF");
        var s = SwitchInfo.Read(bytes, 8);
        await Assert.That(s.JumpTable).IsEqualTo(0x1535C70UL);
        await Assert.That(s.CaseCount).IsEqualTo(0x59);
        await Assert.That(s.ElementSize).IsEqualTo(2);
        await Assert.That(s.Shift).IsEqualTo(2);
        await Assert.That(s.Register).IsEqualTo(137);
    }

    [Test]
    public async Task ArgumentLocationsDecodeEncodePrint()
    {
        var bytes = Convert.FromHexString("0CF005FF23820101030A11FF2382010105FF238A0101");
        using var idb = IdbFile.Open(Samples.Get(Samples.CtData));
        var til = idb.LocalTypes!;
        var type = til.Decode(bytes, default, default);
        var function = (FunctionType)type;
        await Assert.That(function.Args[0].Location!.Value.Register).IsEqualTo(129);
        await Assert.That(function.Args[1].Location!.Value.Register).IsEqualTo(137);
        await Assert.That(TypeEncoder.Encode(type).TypeString.SequenceEqual(bytes)).IsTrue();

        var registers = new RegisterNames(RegisterSet.Arm, 8);
        await Assert.That(registers.GetName(129, 8)).IsEqualTo("X0");
        await Assert.That(registers.GetName(137, 8)).IsEqualTo("X8");
    }
}
