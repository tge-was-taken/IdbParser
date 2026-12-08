// Changes one field in an uncompressed v6 or v910 database (in place) and fixes the CRC.
// Usage: dotnet run mutate.cs -- <file> <hdr16 N | opaque | snap N | run N | runrule M | tail N | typesreverse>
// runrule M: 0 spec rule, 1 also count the last entry, 2 rule + 1, 3 entries left in the page, 4 half the rule.
#:project ../../src/IdbParser/IdbParser.csproj
using System.Buffers.Binary;
using System.IO.Hashing;

string path = args[0];
string what = args[1];
uint value = args.Length > 2 ? Convert.ToUInt32(args[2], 16) : 0;
byte[] file = File.ReadAllBytes(path);
ushort version = BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(0x1E));
bool v910 = version == 910;
if (!v910 && version != 6)
    throw new NotSupportedException($"header version {version}");

int opaque = v910 ? 0x5D : 0x6C;
int snapshots = v910 ? 0xED : 0xFC;
long id0Start;
long id0Length;
if (v910)
{
    if (file[0x20] != 0)
        throw new NotSupportedException("compressed v910 stream");
    id0Start = (long)BinaryPrimitives.ReadUInt64LittleEndian(file.AsSpan(0x0E));
    id0Length = (long)BinaryPrimitives.ReadUInt64LittleEndian(file.AsSpan(0x21));
}
else
{
    long offset = (long)BinaryPrimitives.ReadUInt64LittleEndian(file.AsSpan(0x06));
    if (file[offset] != 0)
        throw new NotSupportedException("compressed id0");
    id0Start = offset + 9;
    id0Length = (long)BinaryPrimitives.ReadUInt64LittleEndian(file.AsSpan((int)offset + 1));
}
var id0 = file.AsSpan((int)id0Start, (int)id0Length);
int pageSize = BinaryPrimitives.ReadUInt16LittleEndian(id0[4..]);
uint root = BinaryPrimitives.ReadUInt32LittleEndian(id0[6..]);
int changed = 0;

switch (what)
{
    case "hdr16":
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x16), value);
        break;
    case "opaque":
        file[opaque] ^= 0x5A;
        break;
    case "snap":
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(v910 ? 0x59 : 0x68));
        if (count == 0)
            throw new InvalidOperationException("no snapshot records");
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(snapshots), value);
        break;
    case "run":
    case "runrule":
    case "tail":
        Visit(file, id0Start, pageSize, root);
        break;
    case "typesreverse":
        ReverseTypes();
        break;
    default:
        throw new ArgumentException(what);
}

// Walks the tree from the root and rewrites every leaf run field or every page tail u32.
void Visit(byte[] data, long start, int size, uint number)
{
    var page = data.AsSpan((int)(start + (long)number * size), size);
    uint preceding = BinaryPrimitives.ReadUInt32LittleEndian(page);
    int entries = BinaryPrimitives.ReadUInt16LittleEndian(page[4..]);
    if (what == "tail")
    {
        BinaryPrimitives.WriteUInt32LittleEndian(page[(6 + entries * 6)..], value);
        changed++;
    }
    if (preceding == 0)
    {
        if (what == "run")
        {
            for (int i = 0; i < entries; i++)
                BinaryPrimitives.WriteUInt16LittleEndian(page[(6 + i * 6 + 2)..], (ushort)value);
            changed += entries;
        }
        else if (what == "runrule")
        {
            for (int i = 0; i < entries; i++)
            {
                int indent = BinaryPrimitives.ReadUInt16LittleEndian(page[(6 + i * 6)..]);
                int end = value == 1 ? entries : entries - 1;
                int run = 0;
                for (int j = i + 1; j < end && BinaryPrimitives.ReadUInt16LittleEndian(page[(6 + j * 6)..]) == indent; j++)
                    run++;
                run = value switch { 2 => run + 1, 3 => entries - 1 - i, 4 => run / 2, _ => run };
                if (BinaryPrimitives.ReadUInt16LittleEndian(page[(6 + i * 6 + 2)..]) != run)
                    changed++;
                BinaryPrimitives.WriteUInt16LittleEndian(page[(6 + i * 6 + 2)..], (ushort)run);
            }
        }
        return;
    }
    Visit(data, start, size, preceding);
    for (int i = 0; i < entries; i++)
        Visit(data, start, size, BinaryPrimitives.ReadUInt32LittleEndian(page[(6 + i * 6)..]));
}

// Stores the local type bucket's entries in reverse order; the bucket length stays the same.
void ReverseTypes()
{
    if (!v910)
        throw new NotSupportedException("typesreverse fixes only the v910 CRC");
    byte[] bucket;
    byte[] reversed;
    using (var idb = IdbParser.IdbFile.Open(path))
    {
        var types = idb.LocalTypes!.Types;
        bucket = types.Bytes.ToArray();
        var output = new List<byte>(bucket.Length);
        for (int i = types.Count - 1; i >= 0; i--)
            output.AddRange(types[i].Raw);
        reversed = [.. output];
        changed = types.Count;
    }
    int at = file.AsSpan().IndexOf(bucket);
    if (at < 0 || reversed.Length != bucket.Length || file.AsSpan(at + 1).IndexOf(bucket) >= 0)
        throw new InvalidOperationException("type bucket not found once");
    reversed.CopyTo(file, at);
}

if (v910)
{
    long streamStart = id0Start;
    uint crc = Crc32.HashToUInt32(file.AsSpan((int)streamStart, file.Length - 4 - (int)streamStart));
    BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(file.Length - 4), crc);
}
else
{
    BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x38), Crc32.HashToUInt32(id0));
}
File.WriteAllBytes(path, file);
Console.WriteLine($"{what} {value:X} changed={changed}");
