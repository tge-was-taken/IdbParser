using IdbParser.Id0;

namespace IdbParser.Salvage;

/// <summary>Output format of a repaired database; null fields keep the input's format.</summary>
public sealed record IdbRepairOptions
{
    public HeaderVersion? Version { get; init; }
    public SectionCompression? Compression { get; init; }

    /// <summary>Folder for temporary files; null uses the system temp folder.</summary>
    public string? TempDirectory { get; init; }
}

/// <summary>A salvaged database: the readable view of what was recovered, and the faults found.</summary>
public sealed class SalvageResult : IDisposable
{
    private readonly string tempFile;

    internal SalvageResult(IdbFile database, SalvageReport report, string tempFile)
    {
        Database = database;
        Report = report;
        this.tempFile = tempFile;
    }

    /// <summary>The recovered records in a rebuilt database (a temporary file, deleted on dispose).</summary>
    public IdbFile Database { get; }

    public SalvageReport Report { get; }

    public void Dispose()
    {
        Database.Dispose();
        File.Delete(tempFile);
    }
}

/// <summary>
/// Opens damaged databases: reads every section without trusting the header or the B-tree links,
/// records each fault, and rebuilds a database IDA loads from what was read. The input is never written.
/// </summary>
public static class IdbSalvage
{
    /// <summary>Salvages <paramref name="path"/> into a temporary rebuilt database. Throws only on I/O errors.</summary>
    public static SalvageResult Open(string path, IdbRepairOptions? options = null)
    {
        options ??= new IdbRepairOptions();
        string folder = options.TempDirectory ?? Path.GetTempPath();
        string temp = Path.Combine(folder, $"idbparser-salvage-{Guid.NewGuid():N}{GetExtension(path)}");
        var report = Build(path, temp, options);
        try
        {
            var database = IdbFile.Open(temp, new IdbOpenOptions { TempDirectory = options.TempDirectory });
            CountTables(database, report);
            return new SalvageResult(database, report, temp);
        }
        catch
        {
            File.Delete(temp);
            throw;
        }
    }

    /// <summary>Salvages <paramref name="inputPath"/> and writes the rebuilt database to <paramref name="outputPath"/>.</summary>
    public static SalvageReport Repair(string inputPath, string outputPath, IdbRepairOptions? options = null)
    {
        if (string.Equals(Path.GetFullPath(inputPath), Path.GetFullPath(outputPath), StringComparison.Ordinal))
            throw new IOException("the output path is the input path; a repair never writes over its input");
        var report = Build(inputPath, outputPath, options ?? new IdbRepairOptions());
        using var database = IdbFile.Open(outputPath);
        CountTables(database, report);
        return report;
    }

    private static string GetExtension(string path) =>
        Path.GetExtension(path).Equals(".idb", StringComparison.OrdinalIgnoreCase) ? ".idb" : ".i64";

    private static SalvageReport Build(string inputPath, string outputPath, IdbRepairOptions options)
    {
        var report = new SalvageReport();
        byte[] file = File.ReadAllBytes(inputPath);
        var container = ContainerSalvage.Read(file, inputPath, report);
        var version = options.Version ?? container.Version;
        var compression = options.Compression ?? container.Compression;
        if (version == HeaderVersion.V910 && compression == SectionCompression.Zlib)
            compression = SectionCompression.Zstd;
        if (version == HeaderVersion.V6 && compression == SectionCompression.Zstd)
            compression = SectionCompression.Zlib;

        var sections = container.Sections;
        var fallback = container.Version == HeaderVersion.V910 || container.Version == HeaderVersion.V6 ? BTreeVersion.V20 : BTreeVersion.V16;
        byte[]? id0 = sections[(int)SectionKind.Id0] is { } raw ? Id0Salvage.Run(raw, fallback, report) : null;
        if (id0 is null)
        {
            report.Add(SalvageFaultKind.SectionMissing, SectionKind.Id0, 0, "no ID0 recovered; the database has no records");
            id0 = Id0Salvage.Run([], BTreeVersion.V20, report);
            report.SetOutcome(SectionKind.Id0, SectionOutcome.Lost);
        }
        else
        {
            bool clean = !report.Faults.Any(f => f.Section == SectionKind.Id0);
            report.SetOutcome(SectionKind.Id0, clean ? SectionOutcome.Intact : SectionOutcome.Repaired);
        }

        string folder = Path.Combine(options.TempDirectory ?? Path.GetTempPath(), $"idbparser-salvage-{Guid.NewGuid():N}");
        Directory.CreateDirectory(folder);
        try
        {
            string name = Path.GetFileNameWithoutExtension(outputPath);
            string extension = Path.GetExtension(outputPath);
            var parts = new byte[]?[IdbHeader.SectionCount];
            parts[(int)SectionKind.Id0] = id0;
            // A database of ID0 alone gives names, segments and the netnode delta for the other sections.
            string context = Path.Combine(folder, "context" + extension);
            Pack(folder, "context", context, parts, container.Magic, HeaderVersion.V910, SectionCompression.None);
            using (var database = IdbFile.Open(context))
            {
                int word = database.Header.WordSize;
                if (!database.Netnodes.TryGetRootNodeId(out _))
                    report.Add(SalvageFaultKind.RecordsLost, SectionKind.Id0, 0, "no Root Node record; database information (processor, address range) lost");
                parts[(int)SectionKind.Id1] = SectionSalvage.SalvageId1(sections[(int)SectionKind.Id1], database, report, out var ranges);
                parts[(int)SectionKind.Nam] = SectionSalvage.SalvageNam(sections[(int)SectionKind.Nam], database, report);
                parts[(int)SectionKind.Til] = SectionSalvage.SalvageTil(sections[(int)SectionKind.Til], report);
                parts[(int)SectionKind.Id2] = SectionSalvage.SalvageId2(sections[(int)SectionKind.Id2], word, ranges, report);
                parts[(int)SectionKind.Seg] = sections[(int)SectionKind.Seg];
                if (parts[(int)SectionKind.Seg] is not null)
                    report.SetOutcome(SectionKind.Seg, SectionOutcome.Intact);
            }
            Pack(folder, name, outputPath, parts, container.Magic, version, compression);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
        return report;
    }

    private static void Pack(string folder, string name, string outputPath, byte[]?[] parts, IdbMagic magic, HeaderVersion version, SectionCompression compression)
    {
        string partFolder = Path.Combine(folder, name + "-parts");
        Directory.CreateDirectory(partFolder);
        for (int i = 0; i < parts.Length; i++)
        {
            if (parts[i] is { } bytes)
                File.WriteAllBytes(Path.Combine(partFolder, name + PartFiles.GetExtension((SectionKind)i)), bytes);
        }
        var options = new IdbPackOptions { Version = version, Compression = compression, Magic = magic };
        PartFiles.PackAsync(partFolder, outputPath, options, useAsync: false, null, CancellationToken.None).AsTask().GetAwaiter().GetResult();
    }

    private static void CountTables(IdbFile database, SalvageReport report)
    {
        Count(report, "segments", () => database.Segments.Count);
        Count(report, "functions", () =>
        {
            long n = 0;
            foreach (var _ in database.Functions)
                n++;
            return n;
        });
        Count(report, "names", () =>
        {
            long n = 0;
            foreach (var _ in database.Names)
                n++;
            return n;
        });
        Count(report, "comments", () =>
        {
            long n = 0;
            foreach (var _ in database.Comments)
                n++;
            return n;
        });
        Count(report, "entry points", () =>
        {
            long n = 0;
            foreach (var _ in database.EntryPoints)
                n++;
            return n;
        });
        Count(report, "import modules", () =>
        {
            long n = 0;
            foreach (var _ in database.Imports)
                n++;
            return n;
        });
        Count(report, "local types", () => database.LocalTypes?.Types.Count ?? 0);
        Count(report, "items", () => database.Flags.EnumerateItems().Count);
    }

    private static void Count(SalvageReport report, string table, Func<long> count)
    {
        try
        {
            report.SetTableCount(table, count());
        }
        catch (Exception e) when (e is InvalidDataException or NotSupportedException or ArgumentOutOfRangeException or IndexOutOfRangeException or KeyNotFoundException)
        {
            report.Add(SalvageFaultKind.TableUnreadable, null, 0, $"{table}: {e.Message}");
        }
    }
}
