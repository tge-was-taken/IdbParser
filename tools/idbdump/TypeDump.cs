using System.Globalization;
using System.Text;
using IdbParser;
using IdbParser.Til;

/// <summary>Type library commands, for the TIL section of a database or a standalone .til file.</summary>
internal static class TypeDump
{
    public static void Print(IdbFile idb, TextWriter output, DumpOptions options)
    {
        var til = idb.LocalTypes;
        if (til is null)
        {
            output.WriteLine("no TIL section");
            return;
        }
        Print(til, output, options);
    }

    public static void Print(TilFile til, TextWriter output, DumpOptions options)
    {
        if (options.TilDirectory is not null)
        {
            foreach (string name in til.LoadBases([options.TilDirectory]))
                output.WriteLine($"// base TIL {name} not found");
        }
        switch (options.Command)
        {
            case DumpCommand.Types when options.Argument is null:
                PrintList(til, output, options.Limit, options.Cancel);
                break;
            case DumpCommand.Types:
                PrintOne(til, output, options.Argument);
                break;
            case DumpCommand.Declarations:
                PrintAll(til, til.Types, output, options.Limit, expandReference: false, options.Cancel);
                break;
            case DumpCommand.Symbols:
                PrintAll(til, til.Symbols, output, options.Limit, expandReference: true, options.Cancel);
                break;
            case DumpCommand.Macros:
                PrintMacros(til, output, options.Limit);
                break;
        }
    }

    private static void PrintHeader(TilFile til, TextWriter output)
    {
        var h = til.Header;
        output.WriteLine($"// format 0x{h.Format:X} flags {h.Flags} \"{h.Description}\"");
        if (h.Dependencies.Length > 0)
            output.WriteLine($"// bases {string.Join(", ", h.Dependencies)}");
        output.WriteLine($"// compiler {h.Compiler} cm 0x{h.Cm:X2} int {h.SizeInt} bool {h.SizeBool} enum {h.SizeEnum} align {h.DefaultAlign}");
        output.WriteLine($"// {til.Symbols.Count} symbols, {til.Types.Count} types, {til.Macros.Count} macros, next ordinal {til.NextOrdinal}");
    }

    private static void PrintList(TilFile til, TextWriter output, long limit, CancellationToken cancel)
    {
        PrintHeader(til, output);
        output.WriteLine("ordinal  size      name");
        long n = 0;
        for (int i = 0; i < til.Types.Count && n < limit; i++, n++)
        {
            cancel.ThrowIfCancellationRequested();
            var entry = til.Types[i];
            string size = TryGetSize(til, i);
            output.WriteLine($"{entry.Ordinal,7}  {size,-8}  {entry.GetName()}");
        }
    }

    private static void PrintOne(TilFile til, TextWriter output, string argument)
    {
        int index;
        TilFile owner = til;
        if (argument.StartsWith('#') && ulong.TryParse(argument.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture, out ulong ordinal))
            index = til.IndexOfOrdinal(ordinal);
        else if (!til.TryFindType(argument, out owner, out index))
            index = -1;
        if (index < 0)
        {
            int symbol = til.Symbols.IndexOf(argument);
            if (symbol < 0)
            {
                output.WriteLine($"{argument}: not found");
                return;
            }
            var entry = til.Symbols[symbol];
            output.WriteLine(new TypePrinter(til).PrintDeclaration(entry.GetName(), til.Decode(entry), expandReference: true));
            return;
        }
        var typeEntry = owner.Types[index];
        output.WriteLine($"// ordinal {typeEntry.Ordinal}, size {TryGetSize(owner, index)}");
        if (!typeEntry.Comment.IsEmpty)
            output.WriteLine($"// {Encoding.UTF8.GetString(typeEntry.Comment)}");
        output.WriteLine(new TypePrinter(owner).PrintDeclaration(typeEntry.GetName(), owner.GetType(index)));
        output.WriteLine($"// flags 0x{typeEntry.Flags:X} sc {typeEntry.StorageClass} type {Convert.ToHexString(typeEntry.TypeString)} fields {Convert.ToHexString(typeEntry.FieldNames)} cmt {Convert.ToHexString(typeEntry.Comment)} fcmts {Convert.ToHexString(typeEntry.FieldComments)}");
    }

    private static void PrintAll(TilFile til, TilBucket bucket, TextWriter output, long limit, bool expandReference, CancellationToken cancel)
    {
        var printer = new TypePrinter(til);
        for (int i = 0; i < bucket.Count && i < limit; i++)
        {
            cancel.ThrowIfCancellationRequested();
            var entry = bucket[i];
            string name = entry.GetName();
            string text;
            try
            {
                text = printer.PrintDeclaration(name, til.Decode(entry), expandReference);
            }
            catch (InvalidDataException e)
            {
                text = $"// {name}: {e.Message}";
            }
            output.WriteLine(text);
        }
    }

    private static void PrintMacros(TilFile til, TextWriter output, long limit)
    {
        for (int i = 0; i < til.Macros.Count && i < limit; i++)
        {
            var macro = til.Macros.GetMacro(i);
            var sb = new StringBuilder("#define ").Append(macro.GetName());
            if (macro.HasParameters)
            {
                sb.Append('(');
                for (int p = 0; p < macro.ParameterCount; p++)
                    sb.Append(p == 0 ? "" : ", ").Append('_').Append(p.ToString(CultureInfo.InvariantCulture));
                sb.Append(')');
            }
            sb.Append(' ');
            foreach (byte b in macro.Value)
            {
                if (b >= 0x80)
                    sb.Append('_').Append((b & 0x7F).ToString(CultureInfo.InvariantCulture));
                else
                    sb.Append((char)b);
            }
            output.WriteLine(sb.ToString());
        }
    }

    private static string TryGetSize(TilFile til, int index)
    {
        try
        {
            long size = TypeLayout.GetSize(til, til.GetType(index));
            return size < 0 ? "-" : size.ToString(CultureInfo.InvariantCulture);
        }
        catch (InvalidDataException)
        {
            return "error";
        }
    }
}
