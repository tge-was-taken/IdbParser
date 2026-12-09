using System.Text;
using IdbParser.Til;

namespace IdbParser.Tests;

public class TilTests
{
    [Test]
    [Arguments(new byte[] { 0x01 }, 0)]
    [Arguments(new byte[] { 0x7F }, 0x7E)]
    [Arguments(new byte[] { 0x81, 0x02 }, 0x100)]
    public async Task ReadsDt(byte[] data, int expected)
    {
        await Assert.That(ReadDt(data)).IsEqualTo((expected, data.Length));
    }

    [Test]
    [Arguments(new byte[] { 0x41 }, 1u)]
    [Arguments(new byte[] { 0x81, 0x40 }, 0x40u)]
    [Arguments(new byte[] { 0x8F, 0xFF, 0x7F }, 0x1FFFFu)]
    public async Task ReadsDe(byte[] data, uint expected)
    {
        await Assert.That(ReadDe(data)).IsEqualTo((expected, data.Length));
    }

    [Test]
    public async Task ReadsShortAndLongSdacl()
    {
        // Short form: alignment code 1..7 from bits 0 and 4-5 (0xD0 -> 3). Long form (code 8):
        // the bits follow as a de-style value and replace the code (Devil4 cSystem:288, cSpuJob).
        await Assert.That(ReadSdacl([0xD0]).Bits).IsEqualTo(3u);
        await Assert.That(ReadSdacl([0xF1, 0x43]).Bits).IsEqualTo(0x43u);
        await Assert.That(ReadSdacl([0xF1, 0x43]).GetAlignment()).IsEqualTo(4);
        await Assert.That(ReadSdacl([0xF1, 0x08]).GetAlignment()).IsEqualTo(128);
    }

    [Test]
    public async Task ReadsTahExtras()
    {
        byte[] data = [0xFE, 0x10, 0x02, 0x0E, .. "__org_typedef"u8, 0x08, .. "jmp_buf"u8];
        var (attributes, used) = ReadTah(data);
        await Assert.That(attributes.Bits).IsEqualTo(0u);
        await Assert.That(attributes.ExtraCount).IsEqualTo(1);
        await Assert.That(Encoding.UTF8.GetString(attributes.GetExtra("__org_typedef")!)).IsEqualTo("jmp_buf");
        await Assert.That(used).IsEqualTo(data.Length);
    }

    [Test]
    public async Task DecodesArrayArgument()
    {
        // ntapi64_win10 __cpuid: void __stdcall(int[4], int), arg 1 a pointer with __org_arrdim 4.
        var function = (FunctionType)Decode("0c510103ff480afe10020d5f5f6f72675f61727264696d03ac040707", "");
        var pointer = (PointerType)function.Args[0].Type;
        await Assert.That(function.Args[0].Flags).IsEqualTo(FunctionArg.ArrayFlag);
        await Assert.That(pointer.OriginalArrayCount).IsEqualTo(4u);
        await Assert.That(function.Args[1].Flags).IsEqualTo(0u);
    }

    [Test]
    public async Task DecodesEnum64WithoutCarry()
    {
        // ntapi64_win10 MACRO_ACCESS_REASON: the low halves of the deltas wrap without carrying.
        var e = (EnumType)Decode("2d03fe20849ffff88040408fff7f40",
            "184143434553535f524541534f4e5f545950455f4d41534b184143434553535f524541534f4e5f444154415f4d41534b");
        await Assert.That(e.Members[0].Value).IsEqualTo(0xFFFF0000UL);
        await Assert.That(e.Members[1].Value).IsEqualTo(0xFFFFUL);
    }

    [Test]
    public async Task ReadsHeader()
    {
        byte[] data =
        [
            .. "IDATIL"u8, 0x12, 0, 0, 0, 0x02, 0, 0, 0, // format 0x12, flags Macros
            0x04, .. "desc"u8, 0x0B, .. "base1,base2"u8,
            0x86, 0x13, 4, 1, 4, 0, // GNU guessed, cm, int, bool, enum, align
        ];
        var header = TilHeader.Read(data);
        await Assert.That(header.Format).IsEqualTo(0x12u);
        await Assert.That(header.Description).IsEqualTo("desc");
        await Assert.That(string.Join(",", header.Dependencies)).IsEqualTo("base1,base2");
        await Assert.That(header.Compiler).IsEqualTo(CompilerId.Gnu);
        await Assert.That(header.CompilerGuessed).IsTrue();
        await Assert.That(header.PointerSize).IsEqualTo(4);
        await Assert.That(TilHeader.GetPointerSize(0x51, 4)).IsEqualTo(8);
        await Assert.That(header.Length).IsEqualTo(data.Length);
        await Assert.That(header.RawBytes.AsSpan().SequenceEqual(data)).IsTrue();
        await Assert.That(header.DependencyBytes.SequenceEqual("base1,base2"u8)).IsTrue();
        await Assert.That(header.DescriptionBytes.SequenceEqual("desc"u8)).IsTrue();
    }

    private static TypeAttributes ReadSdacl(byte[] data) => new TypeStringReader(data).ReadSdacl();

    private static (int, int) ReadDt(byte[] data)
    {
        var reader = new TypeStringReader(data);
        return (reader.ReadDt(), reader.Position);
    }

    private static (uint, int) ReadDe(byte[] data)
    {
        var reader = new TypeStringReader(data);
        return (reader.ReadDe(), reader.Position);
    }

    private static (TypeAttributes, int) ReadTah(byte[] data)
    {
        var reader = new TypeStringReader(data);
        return (reader.ReadTah(), reader.Position);
    }

    private static TilType Decode(string typeHex, string fieldsHex)
    {
        byte[] header = [.. "IDATIL"u8, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x51, 4, 1, 4, 0];
        return TypeDecoder.Decode(TilHeader.Read(header), Convert.FromHexString(typeHex), Convert.FromHexString(fieldsHex), []);
    }

    [Test]
    public async Task GetsMemberBitOffsets()
    {
        string path = Path.Combine(Samples.IdaTilFolder, "gnuunx64.til");
        if (!File.Exists(path))
            Skip.Test($"{path} not found");
        using var til = TilFile.Open(path);
        var tm = (UdtType)til.Decode(til.Types[til.Types.IndexOf("tm")]);
        long[] offsets = TypeLayout.GetMemberBitOffsets(til, tm);
        await Assert.That(string.Join(",", offsets)).IsEqualTo("0,32,64,96,128,160,192,224,256,320,384");
    }
}
