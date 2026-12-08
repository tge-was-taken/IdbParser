using System.Globalization;
using System.Text;
using IdbParser;
using IdbParser.Database;

/// <summary>
/// Applies an edit script (format in scripts/groundtruth/edits.py): one edit per line,
/// "op EA [TEXT]" with EA in hex and \n, \\ escapes in TEXT; no TEXT deletes.
/// </summary>
internal static class EditScript
{
    public static int Apply(IdbFile idb, string path)
    {
        int count = 0;
        int lineNumber = 0;
        foreach (string line in File.ReadLines(path))
        {
            lineNumber++;
            if (line.Length == 0 || line[0] == '#')
                continue;
            string[] parts = line.Split(' ', 3);
            if (parts.Length < 2)
                throw new InvalidDataException($"{path}:{lineNumber}: expected op and address");
            ulong ea = ulong.Parse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            string text = parts.Length > 2 ? Unescape(parts[2]) : "";
            switch (parts[0])
            {
                case "name" when text.Length == 0:
                    idb.Names.DeleteName(ea);
                    break;
                case "name":
                    idb.Names.SetName(ea, text);
                    break;
                case "cmt" or "rcmt":
                    idb.Comments.SetComment(ea, text, parts[0] == "rcmt");
                    break;
                case "pre" or "post":
                    idb.Comments.SetExtraLines(ea, parts[0] == "post", text.Length == 0 ? [] : text.Split('\n'));
                    break;
                case "fcmt" or "frcmt":
                    if (!idb.Functions.TryFind(ea, out var function))
                        throw new InvalidDataException($"{path}:{lineNumber}: no function at 0x{ea:X}");
                    idb.Functions.SetComment(function.Start, text, parts[0] == "frcmt");
                    break;
                case "fadd":
                    idb.Functions.CreateFunction(ea, Arg(text, 0), (FunctionFlags)Arg(text, 1));
                    break;
                case "fdel":
                    idb.Functions.DeleteFunction(ea);
                    break;
                case "fend":
                    idb.Functions.SetEnd(ea, Arg(text, 0));
                    break;
                case "fflags":
                    idb.Functions.SetFlags(ea, (FunctionFlags)Arg(text, 0));
                    break;
                case "tadd":
                    idb.Functions.AppendTail(ea, Arg(text, 0), Arg(text, 1));
                    break;
                case "tdel":
                    idb.Functions.RemoveTail(ea, Arg(text, 0));
                    break;
                case "towner":
                    idb.Functions.SetTailOwner(ea, Arg(text, 0));
                    break;
                case "undef":
                    idb.Items.Undefine(ea, text.Length == 0 ? 1 : Arg(text, 0));
                    break;
                case "data":
                    idb.Items.CreateData(ea, Arg(text, 0), ParseDataType(Word(text, 1, path, lineNumber), path, lineNumber));
                    break;
                case "opnum":
                    idb.Items.SetOperandType(ea, (int)Arg(text, 0), ParseOperandType(Word(text, 1, path, lineNumber), path, lineNumber));
                    break;
                case "segname":
                    idb.Segments.SetName(FindSegment(idb, ea, path, lineNumber), text);
                    break;
                case "segclass":
                    idb.Segments.SetClass(FindSegment(idb, ea, path, lineNumber), text);
                    break;
                case "segperm":
                    idb.Segments.SetPermissions(FindSegment(idb, ea, path, lineNumber), (uint)Arg(text, 0));
                    break;
                case "segalign":
                    idb.Segments.SetAlignment(FindSegment(idb, ea, path, lineNumber), (uint)Arg(text, 0));
                    break;
                case "segcomb":
                    idb.Segments.SetCombination(FindSegment(idb, ea, path, lineNumber), (uint)Arg(text, 0));
                    break;
                case "segcolor":
                    idb.Segments.SetColor(FindSegment(idb, ea, path, lineNumber), (uint)Arg(text, 0));
                    break;
                case "segsreg":
                    idb.Segments.SetDefaultRegister(FindSegment(idb, ea, path, lineNumber), (int)Arg(text, 0), Arg(text, 1));
                    break;
                case "segadd":
                    {
                        uint bits = (uint)Arg(text, 2);
                        idb.Segments.Add(ea, Arg(text, 0), Word(text, 3, path, lineNumber), Word(text, 4, path, lineNumber), (uint)Arg(text, 1), bits == 0 ? null : bits);
                        break;
                    }
                case "segdel":
                    idb.Segments.Delete(FindSegment(idb, ea, path, lineNumber));
                    break;
                case "segstart":
                    idb.Segments.SetStart(FindSegment(idb, ea, path, lineNumber), Arg(text, 0));
                    break;
                case "segend":
                    idb.Segments.SetEnd(FindSegment(idb, ea, path, lineNumber), Arg(text, 0));
                    break;
                case "segbits":
                    idb.Segments.SetBitness(FindSegment(idb, ea, path, lineNumber), (uint)Arg(text, 0));
                    break;
                case "ltset":
                    {
                        string name = Word(text, 0, path, lineNumber);
                        var type = DecodeType(idb, text);
                        if (ea == 0)
                            idb.Types.Add(name, type);
                        else
                            idb.Types.Replace((uint)ea, name, type);
                        break;
                    }
                case "ltdel":
                    idb.Types.Delete((uint)ea);
                    break;
                case "ltname":
                    idb.Types.Rename((uint)ea, Word(text, 0, path, lineNumber));
                    break;
                case "ltalias":
                    idb.Types.SetAlias((uint)ea, (uint)Arg(text, 0));
                    break;
                case "ltdecl":
                    throw new NotSupportedException($"{path}:{lineNumber}: ltdecl needs a C parser; give the serialized type with ltset");
                case "code" or "opoff":
                    throw new NotSupportedException($"{path}:{lineNumber}: {parts[0]} needs the processor module (instruction decoding, xrefs); not supported");
                default:
                    throw new InvalidDataException($"{path}:{lineNumber}: unknown edit {parts[0]}");
            }
            count++;
        }
        return count;
    }

    // ltset arguments after the name: type string, field names, field comments in hex, "-" for empty.
    private static IdbParser.Til.TilType DecodeType(IdbFile idb, string text)
    {
        var words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        byte[] Hex(int i) => i < words.Length && words[i] != "-" ? Convert.FromHexString(words[i]) : [];
        var til = idb.LocalTypes ?? throw new NotSupportedException("the database has no local types section");
        return til.Decode(Hex(1), Hex(2), Hex(3));
    }

    private static ulong FindSegment(IdbFile idb, ulong ea, string path, int lineNumber) =>
        idb.Segments.TryFind(ea, out var segment) ? segment.Start : throw new InvalidDataException($"{path}:{lineNumber}: no segment at 0x{ea:X}");

    private static string Word(string text, int index, string path, int lineNumber)
    {
        var words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return index < words.Length ? words[index] : throw new InvalidDataException($"{path}:{lineNumber}: missing argument {index + 1}");
    }

    private static DataType ParseDataType(string name, string path, int lineNumber) => name switch
    {
        "byte" => DataType.Byte,
        "word" => DataType.Word,
        "dword" => DataType.Dword,
        "qword" => DataType.Qword,
        "tbyte" => DataType.Tbyte,
        "oword" => DataType.Oword,
        "float" => DataType.Float,
        "double" => DataType.Double,
        _ => throw new InvalidDataException($"{path}:{lineNumber}: unsupported data type {name}"),
    };

    private static OperandType ParseOperandType(string name, string path, int lineNumber) => name switch
    {
        "num" or "hex" => OperandType.Hex,
        "dec" => OperandType.Decimal,
        "oct" => OperandType.Octal,
        "bin" => OperandType.Binary,
        "chr" => OperandType.Char,
        "flt" => OperandType.Float,
        _ => throw new InvalidDataException($"{path}:{lineNumber}: unsupported operand type {name}"),
    };

    private static ulong Arg(string text, int index) =>
        ulong.Parse(text.Split(' ', StringSplitOptions.RemoveEmptyEntries)[index], NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static string Unescape(string text)
    {
        if (!text.Contains('\\'))
            return text;
        var result = new StringBuilder(text.Length);
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] == '\\' && i + 1 < text.Length)
            {
                i++;
                result.Append(text[i] == 'n' ? '\n' : text[i]);
            }
            else
            {
                result.Append(text[i]);
            }
        }
        return result.ToString();
    }
}
