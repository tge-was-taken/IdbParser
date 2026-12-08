// Lists the zstd frames of a v910 database stream: offset, compressed and decompressed size.
// Usage: dotnet run zstdframes.cs -- <file.i64>
using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;

byte[] file = File.ReadAllBytes(args[0]);
if (BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(0x1E)) != 910 || file[0x20] != 3)
    throw new NotSupportedException("not a zstd v910 database");
int position = (int)BinaryPrimitives.ReadUInt64LittleEndian(file.AsSpan(0x0E));
byte[] buffer = new byte[1 << 20];
int index = 0;
while (position + 4 <= file.Length && BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(position)) == 0xFD2FB528)
{
    using var decoder = new ZstandardDecoder();
    var source = file.AsSpan(position);
    long produced = 0;
    int consumed = 0;
    while (true)
    {
        var status = decoder.Decompress(source[consumed..], buffer, out int read, out int written);
        consumed += read;
        produced += written;
        if (status == OperationStatus.Done)
            break;
        if (status == OperationStatus.InvalidData || (read == 0 && written == 0))
            throw new InvalidDataException($"frame {index} at 0x{position:X}: {status}");
    }
    byte descriptor = file[position + 4];
    Console.WriteLine($"frame {index}: offset 0x{position:X} compressed {consumed} decompressed {produced} descriptor 0x{descriptor:X2}");
    position += consumed;
    index++;
}
Console.WriteLine($"end 0x{position:X} file 0x{file.Length:X}");
