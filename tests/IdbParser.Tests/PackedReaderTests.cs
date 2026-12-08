namespace IdbParser.Tests;

public class PackedReaderTests
{
    [Test]
    [Arguments(new byte[] { 0x05 }, 5u)]
    [Arguments(new byte[] { 0x81, 0x23 }, 0x123u)]
    [Arguments(new byte[] { 0xC1, 0x02, 0x03, 0x04 }, 0x01020304u)]
    [Arguments(new byte[] { 0xFF, 0x40, 0x00, 0x10, 0x08 }, 0x40001008u)]
    public async Task ReadsDd(byte[] data, uint expected)
    {
        var (value, used) = ReadDd(data);
        await Assert.That(value).IsEqualTo(expected);
        await Assert.That(used).IsEqualTo(data.Length);
    }

    [Test]
    public async Task ReadsDwAndEa()
    {
        // Values the spec checked on np_u: dw FF 54 00 = 0x5400, ea FF 40 00 10 08 01 = 0x140001008.
        await Assert.That(ReadDw([0xFF, 0x54, 0x00])).IsEqualTo((ushort)0x5400);
        await Assert.That(ReadEa([0xFF, 0x40, 0x00, 0x10, 0x08, 0x01], 8)).IsEqualTo(0x140001008UL);
        await Assert.That(ReadEa([0x81, 0x00], 4)).IsEqualTo(0x100UL);
    }

    [Test]
    public async Task ThrowsAtEnd()
    {
        await Assert.That(() => ReadDd([0xC1, 0x02])).Throws<InvalidDataException>();
    }

    private static (uint Value, int Used) ReadDd(byte[] data)
    {
        var reader = new PackedReader(data);
        uint value = reader.ReadDd();
        return (value, reader.Position);
    }

    private static ushort ReadDw(byte[] data) => new PackedReader(data).ReadDw();

    private static ulong ReadEa(byte[] data, int wordSize) => new PackedReader(data).ReadEa(wordSize);
}
