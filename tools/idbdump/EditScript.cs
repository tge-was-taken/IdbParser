using System.Globalization;
using System.Text;
using IdbParser;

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
                default:
                    throw new InvalidDataException($"{path}:{lineNumber}: unknown edit {parts[0]}");
            }
            count++;
        }
        return count;
    }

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
