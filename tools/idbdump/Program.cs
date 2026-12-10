using System.Diagnostics;
using System.Globalization;
using System.Text;
using IdbParser;
using IdbParser.Id0;
using IdbParser.Netnodes;

return await DumpTool.RunAsync(args).ConfigureAwait(false);

internal enum DumpCommand : byte
{
    Summary,
    Walk,
    WalkBack,
    Records,
    Node,
    Names,
    Nodes,
    Folders,
    Info,
    Segments,
    Functions,
    AddressNames,
    Comments,
    Flags,
    AddressType,
    AddressTypes,
    Switch,
    Switches,
    EntryPoints,
    Imports,
    Types,
    Declarations,
    Symbols,
    Macros,
    Checksums,
    Write,
    Json,
    Unpack,
    Pack,
    Salvage,
}

internal sealed record DumpOptions(string Path, DumpCommand Command, string? Argument, long Limit, string? TempDirectory, string? TilDirectory)
{
    public IdbWriteOptions Write { get; init; } = new();

    /// <summary>Options for --pack; compression comes from --compress.</summary>
    public IdbPackOptions Pack { get; init; } = new();

    public bool ShowProgress { get; init; }

    public long PageReleaseInterval { get; init; } = IdbOpenOptions.Default.PageReleaseInterval;

    /// <summary>Edit script applied after open, before the command.</summary>
    public string? EditScript { get; init; }

    /// <summary>C declarations added as local types after open, before the command.</summary>
    public string? DeclarationsPath { get; init; }

    /// <summary>Output path for --json; null writes to stdout.</summary>
    public string? JsonOutput { get; init; }

    /// <summary>Options for --json.</summary>
    public IdbParser.Json.JsonDumpOptions JsonOptions { get; init; } = IdbParser.Json.JsonDumpOptions.Default;

    /// <summary>With --salvage: where to write the repaired database and the report.</summary>
    public string? RepairOutput { get; init; }

    public string? SalvageReportPath { get; init; }

    public CancellationToken Cancel { get; init; }
}

/// <summary>Prints progress to stderr on one line, at most once per percent.</summary>
internal sealed class ConsoleProgress : IProgress<IdbProgress>
{
    private IdbStage stage;
    private long percent = -1;

    public void Report(IdbProgress value)
    {
        long p = value.Total > 0 ? value.Completed * 100 / value.Total : -1;
        if (value.Stage == stage && p == percent)
            return;
        stage = value.Stage;
        percent = p;
        Console.Error.Write(p >= 0 ? $"\r{value.Stage} {p}%   " : $"\r{value.Stage} {value.Completed} bytes   ");
        if (value.Total > 0 && value.Completed == value.Total)
            Console.Error.WriteLine();
    }
}

internal static class DumpTool
{
    private const string Usage = """
        usage: idbdump <file> [command] [--limit N] [--temp DIR] [--til-dir DIR]
               idbdump --pack <folder> -o OUT [--header-version 6|910] [--compress KIND]
               idbdump --salvage <file> [--repair OUT] [--salvage-report PATH]
        <file> is a database or a .til file (only the type commands apply to .til files).
          (none)            header, sections, B-tree header and page stats
          --walk            walk every record forward: count, key order, time
          --walk-back       same, backward
          --records [PFX]   print records, optionally only keys starting with PFX (\xNN escapes)
          --node NAME|0xID  print every record of a netnode
          --names           print name -> node id records
          --nodes           count netnodes
          --folders VIEW    print a folder tree (names, functions, localtypes, structs, enums, imports)
          --info            database info (root node, idainfo)
          --segments        segments
          --functions       functions with their tail chunks and comments
          --nam             named addresses (NAM section) and their names
          --comments        comments and extra lines
          --flags [EA]      ID1 ranges and ID2 entries, or the flags of one address
          --addr-type EA    type of the function or data item at EA, with argument locations
          --addr-types      every address that has a type
          --switch EA       switch info of the indirect jump at EA
          --switches        every switch
          --entries         entry points
          --imports         imported modules and items
          --types [NAME]    list TIL types, or print one type by name or #ordinal
          --decls           print every TIL type as a C declaration
          --symbols         print every TIL symbol as a C declaration
          --macros          print TIL macros
          --til-dir DIR     base TILs named in the TIL header are in DIR (types, edits)
          --checksums       check stored CRC32 values
          --write OUT       write a copy (v6 and v910 only); the input is never modified
          --reencode        with --write: encode every section from the decoded tables
          --rebuild-id0     with --write: write ID0 as a new packed B-tree
          --compress KIND   with --write: none, zlib (v6) or zstd (v910); default keeps the input's
                            with --pack: same kinds, default none
          --unpack DIR      write each section to DIR as IDA's part files (name.id0, .id1, .nam, .til, .id2)
          --pack DIR        pack the part files in DIR (named like OUT, or the only set) into OUT;
                            OUT ending in .idb gets the IDA1 word size marker, else IDA2
          --salvage FILE    read a damaged database page by page, print the faults and recovered counts;
                            exit 1 when it finds faults
          --repair OUT      with --salvage: write the recovered database to OUT, in the input's format
          --salvage-report PATH  with --salvage: also write the report to PATH
          --header-version V  with --pack: 910 (default) or 6
          --edit FILE       apply an edit script first (see scripts/groundtruth/edits.py)
          --add-decls FILE  add the types C declarations in FILE declare as local types first
          --release-mib N   drop mapped pages from RSS after N MiB read (default 64, 0 never)
          --progress        print progress of decompression, writes, checksums and page walks to stderr
          --json            dump every section and record as JSON to stdout (or -o FILE)
          -o FILE           with --json: write to FILE instead of stdout; with --pack: the output database
          --json-pretty     with --json: indent the output
          --json-sections L with --json: comma list of header,sections,id0,netnodes,id1,id2,nam,til,seg,database
          --json-raw FMT    with --json: hex (default), base64 or none for stored bytes
        Ctrl+C cancels; a cancelled --write leaves no output file.
        """;

    private const int CancelledExitCode = 130;

    public static async Task<int> RunAsync(string[] args)
    {
        var options = ParseArgs(args);
        if (options is null)
        {
            Console.Error.WriteLine(Usage);
            return 2;
        }

        using var cancel = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cancel.Cancel();
        };
        options = options with { Cancel = cancel.Token };
        var progress = options.ShowProgress ? new ConsoleProgress() : null;

        using var output = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false), 1 << 16) { AutoFlush = false };
        try
        {
            if (options.Command == DumpCommand.Pack)
            {
                if (options.JsonOutput is not string packed)
                    throw new ArgumentException("--pack needs -o OUT");
                var pack = options.Pack with { Compression = options.Write.Compression ?? SectionCompression.None };
                await IdbFile.PackAsync(options.Path, packed, pack, progress, options.Cancel).ConfigureAwait(false);
                output.WriteLine($"wrote {packed} ({new FileInfo(packed).Length} bytes)");
                return 0;
            }
            if (options.Command == DumpCommand.Salvage)
            {
                var repair = new IdbParser.Salvage.IdbRepairOptions { TempDirectory = options.TempDirectory };
                IdbParser.Salvage.SalvageReport report;
                if (options.RepairOutput is string repaired)
                {
                    report = IdbParser.Salvage.IdbSalvage.Repair(options.Path, repaired, repair);
                }
                else
                {
                    using var result = IdbParser.Salvage.IdbSalvage.Open(options.Path, repair);
                    report = result.Report;
                }
                string text = report.Format();
                output.Write(text);
                if (options.RepairOutput is not null)
                    output.WriteLine($"wrote {options.RepairOutput} ({new FileInfo(options.RepairOutput).Length} bytes)");
                if (options.SalvageReportPath is string reportPath)
                    File.WriteAllText(reportPath, text);
                return report.IsClean ? 0 : 1;
            }
            if (IsTilFile(options.Path))
            {
                if (options.Command is not (DumpCommand.Types or DumpCommand.Declarations or DumpCommand.Symbols or DumpCommand.Macros))
                    options = options with { Command = DumpCommand.Types };
                using var til = IdbParser.Til.TilFile.Open(options.Path);
                TypeDump.Print(til, output, options);
                return 0;
            }
            using var idb = await IdbFile.OpenAsync(options.Path, new IdbOpenOptions { TempDirectory = options.TempDirectory, TilDirectory = options.TilDirectory, PageReleaseInterval = options.PageReleaseInterval }, progress, options.Cancel).ConfigureAwait(false);
            if (options.EditScript is not null)
                Console.Error.WriteLine($"applied {EditScript.Apply(idb, options.EditScript)} edits");
            if (options.DeclarationsPath is not null)
                Console.Error.WriteLine($"added {idb.Types.AddDeclarations(await File.ReadAllTextAsync(options.DeclarationsPath, options.Cancel).ConfigureAwait(false)).Length} types");
            switch (options.Command)
            {
                case DumpCommand.Summary:
                    PrintSummary(idb, output, progress, options.Cancel);
                    break;
                case DumpCommand.Walk:
                    Walk(idb, output, backward: false, options.Cancel);
                    break;
                case DumpCommand.WalkBack:
                    Walk(idb, output, backward: true, options.Cancel);
                    break;
                case DumpCommand.Records:
                    PrintRecords(idb, output, options);
                    break;
                case DumpCommand.Node:
                    PrintNode(idb, output, options);
                    break;
                case DumpCommand.Names:
                    PrintNames(idb, output, options.Limit, options.Cancel);
                    break;
                case DumpCommand.Folders:
                    PrintFolders(idb, output, options.Argument!);
                    break;
                case DumpCommand.Nodes:
                    CountNodes(idb, output, options.Cancel);
                    break;
                case DumpCommand.Write:
                    await IdbWriter.WriteAsync(idb, options.Argument!, options.Write, progress, options.Cancel).ConfigureAwait(false);
                    output.WriteLine($"wrote {options.Argument} ({new FileInfo(options.Argument!).Length} bytes)");
                    break;
                case DumpCommand.Unpack:
                    foreach (string part in await idb.UnpackToAsync(options.Argument!, progress, options.Cancel).ConfigureAwait(false))
                        output.WriteLine($"wrote {part} ({new FileInfo(part).Length} bytes)");
                    break;
                case DumpCommand.Checksums:
                    foreach (var r in await idb.VerifyChecksumsAsync(progress, options.Cancel).ConfigureAwait(false))
                        output.WriteLine($"{(r.Kind?.ToString() ?? "stream"),-8} {r.Status,-11} stored 0x{r.Stored:X8} computed 0x{r.Computed:X8}");
                    break;
                case DumpCommand.Json:
                    WriteJson(idb, output, options);
                    break;
                default:
                    ApiDump.Run(idb, output, options);
                    break;
            }
            return 0;
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            output.Flush();
            if (options.ShowProgress)
                Console.Error.WriteLine();
            Console.Error.WriteLine($"{options.Path}: cancelled");
            return CancelledExitCode;
        }
        catch (IdbParser.Til.DeclarationParseException e)
        {
            output.Flush();
            Console.Error.WriteLine($"{options.DeclarationsPath}:{e.Message}");
            return 1;
        }
        catch (Exception e) when (e is InvalidDataException or NotSupportedException or IOException or InvalidOperationException or ArgumentException)
        {
            output.Flush();
            Console.Error.WriteLine($"{options.Path}: {e.Message}");
            return 1;
        }
    }

    private static bool IsTilFile(string path)
    {
        Span<byte> magic = stackalloc byte[6];
        using var stream = File.OpenRead(path);
        return stream.ReadAtLeast(magic, 6, throwOnEndOfStream: false) == 6 && magic.SequenceEqual("IDATIL"u8);
    }

    private static DumpOptions? ParseArgs(string[] args)
    {
        if (args.Length == 0)
            return null;
        string path = args[0];
        var command = DumpCommand.Summary;
        string? argument = null;
        long limit = long.MaxValue;
        string? temp = null;
        string? tilFolder = null;
        var write = new IdbWriteOptions();
        bool showProgress = false;
        long releaseInterval = IdbOpenOptions.Default.PageReleaseInterval;
        string? editScript = null;
        string? declarationsPath = null;
        string? jsonOutput = null;
        var jsonOptions = IdbParser.Json.JsonDumpOptions.Default;
        var pack = new IdbPackOptions();
        string? repairOutput = null;
        string? salvageReport = null;
        int first = 1;
        if (args[0] == "--salvage" && args.Length > 1)
        {
            command = DumpCommand.Salvage;
            path = args[1];
            first = 2;
        }
        if (args[0] == "--pack" && args.Length > 1)
        {
            command = DumpCommand.Pack;
            path = args[1];
            first = 2;
        }
        for (int i = first; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--walk":
                    command = DumpCommand.Walk;
                    break;
                case "--walk-back":
                    command = DumpCommand.WalkBack;
                    break;
                case "--records":
                    command = DumpCommand.Records;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                        argument = args[++i];
                    break;
                case "--node" when i + 1 < args.Length:
                    command = DumpCommand.Node;
                    argument = args[++i];
                    break;
                case "--names":
                    command = DumpCommand.Names;
                    break;
                case "--nodes":
                    command = DumpCommand.Nodes;
                    break;
                case "--folders" when i + 1 < args.Length:
                    command = DumpCommand.Folders;
                    argument = args[++i];
                    break;
                case "--info":
                    command = DumpCommand.Info;
                    break;
                case "--segments":
                    command = DumpCommand.Segments;
                    break;
                case "--functions":
                    command = DumpCommand.Functions;
                    break;
                case "--nam":
                    command = DumpCommand.AddressNames;
                    break;
                case "--comments":
                    command = DumpCommand.Comments;
                    break;
                case "--flags":
                    command = DumpCommand.Flags;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                        argument = args[++i];
                    break;
                case "--addr-type" when i + 1 < args.Length:
                    command = DumpCommand.AddressType;
                    argument = args[++i];
                    break;
                case "--addr-types":
                    command = DumpCommand.AddressTypes;
                    break;
                case "--switch" when i + 1 < args.Length:
                    command = DumpCommand.Switch;
                    argument = args[++i];
                    break;
                case "--switches":
                    command = DumpCommand.Switches;
                    break;
                case "--entries":
                    command = DumpCommand.EntryPoints;
                    break;
                case "--imports":
                    command = DumpCommand.Imports;
                    break;
                case "--types":
                    command = DumpCommand.Types;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                        argument = args[++i];
                    break;
                case "--decls":
                    command = DumpCommand.Declarations;
                    break;
                case "--symbols":
                    command = DumpCommand.Symbols;
                    break;
                case "--macros":
                    command = DumpCommand.Macros;
                    break;
                case "--til-dir" when i + 1 < args.Length:
                    tilFolder = args[++i];
                    break;
                case "--write" when i + 1 < args.Length:
                    command = DumpCommand.Write;
                    argument = args[++i];
                    break;
                case "--reencode":
                    write = write with { Reencode = true };
                    break;
                case "--rebuild-id0":
                    write = write with { RebuildId0 = true };
                    break;
                case "--compress" when i + 1 < args.Length:
                    write = write with
                    {
                        Compression = args[++i] switch
                        {
                            "none" => SectionCompression.None,
                            "zlib" => SectionCompression.Zlib,
                            "zstd" => SectionCompression.Zstd,
                            _ => throw new ArgumentException($"unknown compression {args[i]}"),
                        },
                    };
                    break;
                case "--unpack" when i + 1 < args.Length:
                    command = DumpCommand.Unpack;
                    argument = args[++i];
                    break;
                case "--repair" when command == DumpCommand.Salvage && i + 1 < args.Length:
                    repairOutput = args[++i];
                    break;
                case "--salvage-report" when command == DumpCommand.Salvage && i + 1 < args.Length:
                    salvageReport = args[++i];
                    break;
                case "--header-version" when i + 1 < args.Length:
                    pack = pack with
                    {
                        Version = args[++i] switch
                        {
                            "6" => HeaderVersion.V6,
                            "910" => HeaderVersion.V910,
                            _ => throw new ArgumentException($"unknown header version {args[i]}"),
                        },
                    };
                    break;
                case "--checksums":
                    command = DumpCommand.Checksums;
                    break;
                case "--limit" when i + 1 < args.Length:
                    limit = long.Parse(args[++i], CultureInfo.InvariantCulture);
                    break;
                case "--temp" when i + 1 < args.Length:
                    temp = args[++i];
                    break;
                case "--progress":
                    showProgress = true;
                    break;
                case "--release-mib" when i + 1 < args.Length:
                    releaseInterval = long.Parse(args[++i], CultureInfo.InvariantCulture) << 20;
                    break;
                case "--edit" when i + 1 < args.Length:
                    editScript = args[++i];
                    break;
                case "--add-decls" when i + 1 < args.Length:
                    declarationsPath = args[++i];
                    break;
                case "--json":
                    command = DumpCommand.Json;
                    break;
                case "-o" when i + 1 < args.Length:
                    jsonOutput = args[++i];
                    break;
                case "--json-pretty":
                    jsonOptions = jsonOptions with { Indented = true };
                    break;
                case "--json-sections" when i + 1 < args.Length:
                    jsonOptions = jsonOptions with { Sections = ParseSections(args[++i]) };
                    break;
                case "--json-raw" when i + 1 < args.Length:
                    jsonOptions = jsonOptions with
                    {
                        RawFormat = args[++i] switch
                        {
                            "hex" => IdbParser.Json.JsonRawFormat.Hex,
                            "base64" => IdbParser.Json.JsonRawFormat.Base64,
                            "none" => IdbParser.Json.JsonRawFormat.None,
                            _ => throw new ArgumentException($"unknown raw format {args[i]}"),
                        },
                    };
                    break;
                default:
                    return null;
            }
        }
        return new DumpOptions(path, command, argument, limit, temp, tilFolder) { Write = write, Pack = pack, ShowProgress = showProgress, EditScript = editScript, DeclarationsPath = declarationsPath, PageReleaseInterval = releaseInterval, JsonOutput = jsonOutput, JsonOptions = jsonOptions, RepairOutput = repairOutput, SalvageReportPath = salvageReport };
    }

    private static IdbParser.Json.JsonDumpSection ParseSections(string list)
    {
        var sections = IdbParser.Json.JsonDumpSection.None;
        foreach (string part in list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            sections |= part.ToLowerInvariant() switch
            {
                "header" => IdbParser.Json.JsonDumpSection.Header,
                "sections" => IdbParser.Json.JsonDumpSection.Sections,
                "id0" => IdbParser.Json.JsonDumpSection.Id0,
                "netnodes" => IdbParser.Json.JsonDumpSection.Netnodes,
                "id1" => IdbParser.Json.JsonDumpSection.Id1,
                "id2" => IdbParser.Json.JsonDumpSection.Id2,
                "nam" => IdbParser.Json.JsonDumpSection.Nam,
                "til" => IdbParser.Json.JsonDumpSection.Til,
                "seg" => IdbParser.Json.JsonDumpSection.Seg,
                "database" => IdbParser.Json.JsonDumpSection.Database,
                "all" => IdbParser.Json.JsonDumpSection.All,
                _ => throw new ArgumentException($"unknown json section {part}"),
            };
        }
        return sections;
    }

    private static void WriteJson(IdbFile idb, TextWriter output, DumpOptions options)
    {
        Stream target = options.JsonOutput is { } path
            ? new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None)
            : Console.OpenStandardOutput();
        IdbParser.Json.JsonDumpReport report;
        try
        {
            report = IdbParser.Json.IdbJsonDump.Write(idb, target, options.JsonOptions);
        }
        finally
        {
            if (options.JsonOutput is not null)
                target.Dispose();
            else
                target.Flush();
        }
        if (options.JsonOutput is { } outPath)
            output.WriteLine($"wrote {outPath} ({report.BytesWritten} bytes, {report.Failures.Count} failures)");
        else
            Console.Error.WriteLine($"{report.BytesWritten} bytes, {report.Failures.Count} failures");
    }

    private static void PrintSummary(IdbFile idb, TextWriter output, IProgress<IdbProgress>? progress, CancellationToken cancel)
    {
        var h = idb.Header;
        output.WriteLine($"file        {idb.Path}");
        output.WriteLine($"size        {idb.FileLength}");
        output.WriteLine($"magic       {h.Magic} (word {h.WordSize})");
        output.WriteLine($"version     {(ushort)h.Version}");
        if (h.Version == HeaderVersion.V910)
            output.WriteLine($"stream      offset 0x{h.StreamOffset:X}, {h.StreamCompression}");
        output.WriteLine($"snapshots   {h.SnapshotCount}");
        if (h.Description.Length > 0)
            output.WriteLine($"description {h.Description}");
        output.WriteLine();
        output.WriteLine("section  offset        stored        compression  length        checksum");
        foreach (var s in h.Sections)
        {
            if (!s.IsPresent)
                continue;
            string length = s.Length >= 0 ? s.Length.ToString(CultureInfo.InvariantCulture) : "?";
            output.WriteLine($"{s.Kind,-8} 0x{s.DataOffset,-11:X} {s.StoredLength,-13} {s.Compression,-12} {length,-13} 0x{s.Checksum:X8}");
        }

        if (!h.GetSection(SectionKind.Id0).IsPresent)
            return;
        var sw = Stopwatch.StartNew();
        var tree = idb.Id0;
        long loadMs = sw.ElapsedMilliseconds;
        output.WriteLine();
        output.WriteLine($"id0 b-tree  {tree.Version}, page size {tree.PageSize}, root {tree.RootPage}, {tree.RecordCount} records, {tree.PageCount} pages ({tree.SectionPageCount} in section), first free {tree.FirstFreePage}");
        if (loadMs > 0)
            output.WriteLine($"id0 load    {loadMs} ms");
        sw.Restart();
        var stats = tree.ComputeStats(progress, cancel);
        output.WriteLine($"page walk   depth {stats.Depth}, {stats.IndexPages} index pages, {stats.LeafPages} leaf pages, {stats.IndexRecords} index records, {stats.LeafRecords} leaf records, {stats.Records} total ({sw.ElapsedMilliseconds} ms)");
        if (stats.Records != tree.RecordCount)
            output.WriteLine($"WARNING     page walk count {stats.Records} != header count {tree.RecordCount}");

        var nodes = idb.Netnodes;
        if (nodes.TryGetNode("Root Node", out var root))
        {
            output.WriteLine($"root node   0x{root.Id:X}");
            if (root.TryGetValue(out var input))
                output.WriteLine($"  input     {Encoding.UTF8.GetString(TrimNul(input))}");
            string? version = root.GetSupString(1303);
            if (version is not null)
                output.WriteLine($"  ida       {version}");
            string? format = root.GetSupString(1);
            if (format is not null)
                output.WriteLine($"  format    {format}");
        }
    }

    private static void Walk(IdbFile idb, TextWriter output, bool backward, CancellationToken cancel)
    {
        var sw = Stopwatch.StartNew();
        var tree = idb.Id0;
        var cursor = tree.CreateCursor();
        Span<byte> previous = stackalloc byte[BTree.MaxKeyLength];
        int previousLength = -1;
        long count = 0, disorder = 0, keyBytes = 0, valueBytes = 0;
        bool valid = backward ? cursor.MoveLast() : cursor.MoveFirst();
        while (valid)
        {
            var key = cursor.Key;
            if (previousLength >= 0)
            {
                int cmp = key.SequenceCompareTo(previous[..previousLength]);
                if (backward ? cmp >= 0 : cmp <= 0)
                    disorder++;
            }
            key.CopyTo(previous);
            previousLength = key.Length;
            keyBytes += key.Length;
            valueBytes += cursor.Value.Length;
            if (++count % 4096 == 0)
                cancel.ThrowIfCancellationRequested();
            valid = backward ? cursor.MovePrev() : cursor.MoveNext();
        }
        output.WriteLine($"{(backward ? "backward" : "forward")} walk: {count} records (header {tree.RecordCount}), {disorder} out of order, key bytes {keyBytes}, value bytes {valueBytes}, {sw.ElapsedMilliseconds} ms");
    }

    private static void PrintRecords(IdbFile idb, TextWriter output, DumpOptions options)
    {
        int word = idb.Header.WordSize;
        var prefix = ParseEscaped(options.Argument ?? "");
        long n = 0;
        foreach (var record in idb.Id0.EnumeratePrefix(prefix))
        {
            if (n++ >= options.Limit)
                break;
            options.Cancel.ThrowIfCancellationRequested();
            WriteKey(output, record.Key, word);
            output.Write(" = ");
            WriteValue(output, record.Value);
            output.WriteLine();
        }
    }

    private static void PrintNode(IdbFile idb, TextWriter output, DumpOptions options)
    {
        var nodes = idb.Netnodes;
        string arg = options.Argument!;
        Netnode node;
        if (arg.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            node = nodes.GetNode(ulong.Parse(arg.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
        else if (!nodes.TryGetNode(arg, out node))
        {
            output.WriteLine($"no node named '{arg}'");
            return;
        }

        output.WriteLine($"node 0x{node.Id:X} {node.GetName()}");
        long n = 0;
        foreach (var record in node.EnumerateAll())
        {
            if (n++ >= options.Limit)
                break;
            options.Cancel.ThrowIfCancellationRequested();
            output.Write("  ");
            output.Write(FormatTag(record.Tag));
            output.Write(' ');
            if (record.HasIndex)
                output.Write($"0x{record.Index:X}");
            else
                WriteText(output, record.SubKey);
            output.Write(" = ");
            WriteValue(output, record.Value);
            output.WriteLine();
        }
    }

    private static void PrintNames(IdbFile idb, TextWriter output, long limit, CancellationToken cancel)
    {
        long n = 0;
        foreach (var name in idb.Netnodes.EnumerateNames())
        {
            if (n++ >= limit)
                break;
            cancel.ThrowIfCancellationRequested();
            WriteText(output, name.Name);
            output.WriteLine($" -> 0x{name.Id:X}");
        }
    }

    private static void PrintFolders(IdbFile idb, TextWriter output, string view)
    {
        if (!Enum.TryParse<IdbParser.Database.FolderView>(view, ignoreCase: true, out var kind))
            throw new ArgumentException($"unknown folder view '{view}'");
        if (!idb.TryGetFolderTree(kind, out var tree))
        {
            output.WriteLine("no folder tree");
            return;
        }
        foreach (var folder in tree.Folders)
        {
            output.WriteLine($"folder {folder.Index} {tree.GetPath(folder)} version {folder.Version} flags {folder.Flags} parent {folder.Parent} count {folder.Values.Count}");
            for (int i = 0; i < folder.Values.Count; i++)
                output.WriteLine(folder.IsFolder[i] ? $"  dir {folder.Values[i]}" : $"  0x{folder.Values[i]:X}");
        }
    }

    private static void CountNodes(IdbFile idb, TextWriter output, CancellationToken cancel)
    {
        var sw = Stopwatch.StartNew();
        long count = 0, internalCount = 0;
        var nodes = idb.Netnodes;
        foreach (ulong id in nodes.EnumerateNodeIds())
        {
            if (++count % 4096 == 0)
                cancel.ThrowIfCancellationRequested();
            if ((id & nodes.InternalNodeBase) == nodes.InternalNodeBase)
                internalCount++;
        }
        output.WriteLine($"{count} netnodes, {internalCount} internal ({sw.ElapsedMilliseconds} ms)");
    }

    private static void WriteKey(TextWriter output, ReadOnlySpan<byte> key, int word)
    {
        if (NetnodeKey.TryParse(key, word, out ulong node, out var tag, out var rest))
        {
            output.Write($".{node:X} {FormatTag(tag)}");
            if (rest.Length == word)
                output.Write($" 0x{NetnodeKey.ReadWord(rest, word):X}");
            else if (rest.Length > 0)
            {
                output.Write(' ');
                WriteText(output, rest);
            }
            return;
        }
        WriteText(output, key);
    }

    private static string FormatTag(NetnodeTag tag) =>
        (byte)tag is >= 0x21 and < 0x7F ? ((char)tag).ToString() : $"\\x{(byte)tag:X2}";

    private static void WriteValue(TextWriter output, ReadOnlySpan<byte> value)
    {
        const int MaxShown = 48;
        var shown = value[..Math.Min(value.Length, MaxShown)];
        output.Write(Convert.ToHexString(shown));
        if (value.Length > MaxShown)
            output.Write($"... ({value.Length} bytes)");
        output.Write("  \"");
        WriteText(output, shown);
        output.Write('"');
    }

    private static void WriteText(TextWriter output, ReadOnlySpan<byte> bytes)
    {
        foreach (byte b in bytes)
        {
            if (b is >= 0x20 and < 0x7F and not (byte)'\\')
                output.Write((char)b);
            else
                output.Write($"\\x{b:X2}");
        }
    }

    private static ReadOnlySpan<byte> TrimNul(ReadOnlySpan<byte> s) => s.Length > 0 && s[^1] == 0 ? s[..^1] : s;

    private static byte[] ParseEscaped(string text)
    {
        var bytes = new List<byte>(text.Length);
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] == '\\' && i + 3 < text.Length + 0 && text[i + 1] == 'x')
            {
                bytes.Add(byte.Parse(text.AsSpan(i + 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                i += 3;
            }
            else
                bytes.Add((byte)text[i]);
        }
        return [.. bytes];
    }
}
