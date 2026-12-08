using System.Globalization;
using System.Text;
using IdbParser;
using IdbParser.Database;

/// <summary>Subcommands that print the high-level database model.</summary>
internal static class ApiDump
{
    public static void Run(IdbFile idb, TextWriter output, DumpOptions options)
    {
        switch (options.Command)
        {
            case DumpCommand.Info:
                PrintInfo(idb, output);
                break;
            case DumpCommand.Segments:
                PrintSegments(idb, output);
                break;
            case DumpCommand.Functions:
                PrintFunctions(idb, output, options.Limit, options.Cancel);
                break;
            case DumpCommand.AddressNames:
                PrintNames(idb, output, options.Limit, options.Cancel);
                break;
            case DumpCommand.Comments:
                PrintComments(idb, output, options.Limit, options.Cancel);
                break;
            case DumpCommand.Flags:
                PrintFlags(idb, output, options);
                break;
            case DumpCommand.EntryPoints:
                PrintEntryPoints(idb, output, options.Limit, options.Cancel);
                break;
            case DumpCommand.Imports:
                PrintImports(idb, output, options.Limit, options.Cancel);
                break;
            case DumpCommand.Types or DumpCommand.Declarations or DumpCommand.Symbols or DumpCommand.Macros:
                TypeDump.Print(idb, output, options);
                break;
        }
    }

    private static void PrintInfo(IdbFile idb, TextWriter output)
    {
        var info = idb.Info;
        output.WriteLine($"root node       0x{info.RootNodeId:X}");
        output.WriteLine($"processor       {info.Processor}");
        output.WriteLine($"bitness         {info.AppBitness}");
        output.WriteLine($"idainfo version {info.InfoVersion}");
        Line(output, "ida version", info.IdaVersion);
        Line(output, "db version", info.DatabaseVersion?.ToString(CultureInfo.InvariantCulture));
        Line(output, "created", info.CreationTime is ulong t ? DateTimeOffset.FromUnixTimeSeconds((long)t).ToString("u", CultureInfo.InvariantCulture) : null);
        Line(output, "input path", info.InputPath);
        Line(output, "file format", info.FileFormatName);
        Line(output, "input size", info.InputFileSize?.ToString(CultureInfo.InvariantCulture));
        Line(output, "input crc32", info.InputCrc32 is uint crc ? $"0x{crc:X8}" : null);
        Line(output, "input md5", info.InputMd5 is { } md5 ? Convert.ToHexStringLower(md5) : null);
        Line(output, "input sha256", info.InputSha256 is { } sha ? Convert.ToHexStringLower(sha) : null);
        Line(output, "image base", Hex(info.ImageBase));
        Line(output, "min ea", Hex(info.MinEa));
        Line(output, "max ea", Hex(info.MaxEa));
        Line(output, "start ea", Hex(info.StartEa));
        Line(output, "main ea", Hex(info.MainEa));
        Line(output, "lflags", Hex(info.Lflags));
        if (info.NetDelta != 0)
            output.WriteLine($"net delta       0x{info.NetDelta:X}");
        if (info.Compiler is { } cc)
            Line(output, "compiler", $"{cc.Id}{(cc.Guessed ? " (guessed)" : "")} cm 0x{cc.Cm:X2} int {cc.SizeInt} bool {cc.SizeBool} enum {cc.SizeEnum} align {cc.DefaultAlign} short {cc.SizeShort} long {cc.SizeLong} llong {cc.SizeLongLong} ldbl {cc.SizeLongDouble}");
    }

    private static void PrintSegments(IdbFile idb, TextWriter output)
    {
        var segments = idb.Segments;
        output.WriteLine("start            end              name             class    perm bits type align comb sel");
        foreach (var s in segments)
        {
            output.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"{s.Start,-16:X} {s.End,-16:X} {segments.GetName(s),-16} {segments.GetClass(s),-8} {s.Permissions,-4} {s.AddressBits,-4} {s.Type,-4} {s.Align,-5} {s.Combination,-4} 0x{s.Selector:X}"));
        }
    }

    private static void PrintFunctions(IdbFile idb, TextWriter output, long limit, CancellationToken cancel)
    {
        var functions = idb.Functions;
        var names = idb.Names;
        var tails = new Dictionary<ulong, List<FunctionChunk>>();
        foreach (var chunk in functions.EnumerateChunks())
        {
            cancel.ThrowIfCancellationRequested();
            if (!chunk.IsTail)
                continue;
            foreach (ulong owner in functions.GetReferers(chunk))
            {
                if (!tails.TryGetValue(owner, out var list))
                    tails[owner] = list = [];
                list.Add(chunk);
            }
        }
        long n = 0;
        foreach (var f in functions)
        {
            if (n++ >= limit)
                break;
            cancel.ThrowIfCancellationRequested();
            output.Write(string.Create(CultureInfo.InvariantCulture, $"{f.Start:X}-{f.End:X} flags 0x{(ulong)f.Flags:X} frame {f.FrameSize} regs {f.SavedRegsSize} args {f.ArgsSize}"));
            string? name = names.GetName(f.Start);
            if (name is not null)
                output.Write($" {name}");
            output.WriteLine();
            if (tails.TryGetValue(f.Start, out var list))
            {
                foreach (var t in list)
                    output.WriteLine($"  tail {t.Start:X}-{t.End:X}");
            }
            WriteComment(output, "  comment", functions.GetComment(f.Start, repeatable: false));
            WriteComment(output, "  repeatable", functions.GetComment(f.Start, repeatable: true));
        }
    }

    private static void PrintNames(IdbFile idb, TextWriter output, long limit, CancellationToken cancel)
    {
        long n = 0;
        foreach (var entry in idb.Names)
        {
            if (n++ >= limit)
                break;
            cancel.ThrowIfCancellationRequested();
            output.WriteLine($"{entry.Address:X} {entry.GetName()}");
        }
        output.WriteLine($"{idb.Names.Count} names");
    }

    private static void PrintComments(IdbFile idb, TextWriter output, long limit, CancellationToken cancel)
    {
        long n = 0;
        foreach (var c in idb.Comments)
        {
            if (n++ >= limit)
                break;
            cancel.ThrowIfCancellationRequested();
            string kind = c.Kind switch
            {
                CommentKind.Regular => "cmt",
                CommentKind.Repeatable => "rpt",
                CommentKind.Anterior => $"pre{c.Line}",
                _ => $"post{c.Line}",
            };
            output.WriteLine($"{c.Address:X} {kind} {Escape(c.GetText())}");
        }
    }

    private static void PrintFlags(IdbFile idb, TextWriter output, DumpOptions options)
    {
        var flags = idb.Flags;
        if (options.Argument is { } arg)
        {
            ulong ea = ulong.Parse(arg.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? arg[2..] : arg, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            output.WriteLine(flags.TryGetFlags(ea, out uint f) ? $"{ea:X} 0x{f:X8} {Describe(f)}" : $"{ea:X} no flags");
            return;
        }
        foreach (var r in flags.Ranges)
        {
            options.Cancel.ThrowIfCancellationRequested();
            var words = flags.GetFlags(r);
            long code = 0, data = 0;
            foreach (uint f in words)
            {
                if (ByteFlags.IsCode(f))
                    code++;
                else if (ByteFlags.IsData(f))
                    data++;
            }
            output.WriteLine($"id1 {r.Start:X}-{r.End:X} at 0x{r.Offset:X}: {code} code heads, {data} data heads");
        }
        long n = 0;
        foreach (var e in flags.SparseEntries)
        {
            if (n++ >= options.Limit)
                break;
            options.Cancel.ThrowIfCancellationRequested();
            output.WriteLine($"id2 {e.Start:X} len 0x{e.Length:X} 0x{e.Flags:X8} {Describe(e.Flags)}");
        }
        foreach (var item in flags.EnumerateItems())
        {
            options.Cancel.ThrowIfCancellationRequested();
            output.WriteLine($"item {item.Start:X}-{item.End:X} next {item.Next:X} 0x{item.Flags:X8} {Describe(item.Flags)}");
        }
    }

    private static void PrintEntryPoints(IdbFile idb, TextWriter output, long limit, CancellationToken cancel)
    {
        long n = 0;
        foreach (var e in idb.EntryPoints)
        {
            if (n++ >= limit)
                break;
            cancel.ThrowIfCancellationRequested();
            output.Write($"{e.Address:X} ordinal 0x{e.Ordinal:X} {e.GetName()}");
            if (e.GetForwarder() is { } forwarder)
                output.Write($" -> {forwarder}");
            output.WriteLine();
        }
    }

    private static void PrintImports(IdbFile idb, TextWriter output, long limit, CancellationToken cancel)
    {
        var imports = idb.Imports;
        foreach (var module in imports)
        {
            output.WriteLine($"{module.GetName()} (node 0x{module.Node:X})");
            long n = 0;
            foreach (var item in imports.EnumerateItems(module.Node))
            {
                if (n++ >= limit)
                    break;
                cancel.ThrowIfCancellationRequested();
                output.WriteLine(item.Ordinal != 0 ? $"  {item.Address:X} ordinal {item.Ordinal}" : $"  {item.Address:X} {item.GetName()}");
            }
        }
    }

    private static string Describe(uint f)
    {
        var text = new StringBuilder();
        text.Append(ByteFlags.IsCode(f) ? "code" : ByteFlags.IsData(f) ? "data" : ByteFlags.IsTail(f) ? "tail" : "unknown");
        if (ByteFlags.TryGetByte(f, out byte b))
            text.Append(CultureInfo.InvariantCulture, $" byte 0x{b:X2}");
        if ((f & ByteFlags.HasName) != 0)
            text.Append(" name");
        if ((f & ByteFlags.HasComment) != 0)
            text.Append(" comment");
        if ((f & ByteFlags.HasXrefs) != 0)
            text.Append(" xrefs");
        if (ByteFlags.IsCode(f) && (f & ByteFlags.FunctionStart) != 0)
            text.Append(" func");
        return text.ToString();
    }

    private static void WriteComment(TextWriter output, string label, string? text)
    {
        if (text is not null)
            output.WriteLine($"{label} {Escape(text)}");
    }

    private static void Line(TextWriter output, string label, string? value)
    {
        if (value is not null)
            output.WriteLine($"{label,-15} {value}");
    }

    private static string? Hex(ulong? value) => value is ulong v ? $"0x{v:X}" : null;

    private static string? Hex(uint? value) => value is uint v ? $"0x{v:X}" : null;

    private static string Escape(string text) => text.Replace("\n", "\\n", StringComparison.Ordinal);
}
