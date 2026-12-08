using IdbParser;

if (args.Length < 1)
{
    Console.Error.WriteLine("usage: Examples <file.i64|file.idb> [output]");
    return 1;
}

ReadExample(args[0]);
EditExample(args[0], args.Length > 1 ? args[1] : null);
await OpenAsyncExample(args[0]);
return 0;

// Read: header, functions, names.
static void ReadExample(string path)
{
    using var idb = IdbFile.Open(path);
    Console.WriteLine($"magic {idb.Header.Magic}, version {idb.Header.Version}, processor {idb.Info.Processor}");

    long functions = 0;
    foreach (var chunk in idb.Functions)
        functions++;
    Console.WriteLine($"{functions} functions, {idb.Names.Count} names");

    foreach (var named in idb.Names)
    {
        Console.WriteLine($"first name: 0x{named.Address:x} {named.GetName()}");
        break;
    }
}

// Edit and write: rename an address, comment it, write a copy.
static void EditExample(string path, string? output)
{
    using var idb = IdbFile.Open(path);
    ulong ea = 0;
    foreach (var named in idb.Names)
    {
        ea = named.Address;
        break;
    }
    if (ea == 0)
        return;

    idb.Names.SetName(ea, "renamed_by_example");
    idb.Comments.SetComment(ea, "edited with IdbParser", repeatable: false);

    output ??= Path.Combine(Path.GetTempPath(), "idbparser-example" + Path.GetExtension(path));
    IdbWriter.Write(idb, output);
    Console.WriteLine($"wrote {output}");
}

// Async open and write with progress.
static async Task OpenAsyncExample(string path)
{
    var progress = new Progress<IdbProgress>(_ => { });
    using var idb = await IdbFile.OpenAsync(path, progress: progress);
    await idb.LoadSectionsAsync(progress);
    var results = await idb.VerifyChecksumsAsync(progress);
    Console.WriteLine($"{results.Length} sections checked");
}
