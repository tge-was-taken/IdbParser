namespace IdbParser.Salvage;

/// <summary>What a salvage found wrong in the input.</summary>
public enum SalvageFaultKind : byte
{
    /// <summary>The file ends before a header field, a section or the checksum.</summary>
    Truncated,
    BadMagic,
    BadHeaderField,
    ChecksumMismatch,
    /// <summary>A section offset or length points outside the file or into another section.</summary>
    BadSectionBounds,
    /// <summary>A compressed stream stops decoding or decodes to a different length.</summary>
    DecompressionFailed,
    SectionMissing,
    BadPage,
    BadRecord,
    DuplicateRecord,
    /// <summary>The ID0 header record count is larger than the records found.</summary>
    RecordsLost,
    BadSectionHeader,
    BadEntry,
    /// <summary>Two sections disagree, e.g. a NAM address with no name in ID0.</summary>
    Inconsistent,
    /// <summary>A typed table could not be read from the salvaged database.</summary>
    TableUnreadable,
    /// <summary>Header data the rebuilt database does not keep (description, snapshots).</summary>
    NotKept,
}

/// <summary>One fault: its kind, the section, the offset (file offset for header and container faults, section offset otherwise) and what was skipped.</summary>
public sealed record SalvageFault(SalvageFaultKind Kind, SectionKind? Section, long Offset, string Detail)
{
    public override string ToString() =>
        $"{Kind}{(Section is { } kind ? " " + kind : "")} at 0x{Offset:X}: {Detail}";
}

/// <summary>What happened to a section during salvage.</summary>
public enum SectionOutcome : byte
{
    /// <summary>Absent in the input and not needed.</summary>
    Absent,
    /// <summary>Read without faults and kept as is.</summary>
    Intact,
    /// <summary>Kept with damaged parts dropped or fixed.</summary>
    Repaired,
    /// <summary>Written again from what other sections hold.</summary>
    Rebuilt,
    /// <summary>Nothing usable; an empty section is written.</summary>
    Lost,
}

/// <summary>Faults found while salvaging a database, and what was recovered.</summary>
public sealed class SalvageReport
{
    private readonly List<SalvageFault> faults = [];
    private readonly Dictionary<string, long> tableCounts = new(StringComparer.Ordinal);
    private readonly SectionOutcome[] outcomes = new SectionOutcome[IdbHeader.SectionCount];

    public IReadOnlyList<SalvageFault> Faults => faults;

    /// <summary>Record count the ID0 header states; null when the header page is unreadable.</summary>
    public long? Id0RecordsStated { get; internal set; }

    public long Id0RecordsRecovered { get; internal set; }

    /// <summary>Record counts of the typed tables of the salvaged database, by table name.</summary>
    public IReadOnlyDictionary<string, long> TableCounts => tableCounts;

    public bool IsClean => faults.Count == 0;

    public SectionOutcome GetOutcome(SectionKind kind) => outcomes[(int)kind];

    internal void SetOutcome(SectionKind kind, SectionOutcome outcome) => outcomes[(int)kind] = outcome;

    internal void SetTableCount(string table, long count) => tableCounts[table] = count;

    internal void Add(SalvageFaultKind kind, SectionKind? section, long offset, string detail) =>
        faults.Add(new SalvageFault(kind, section, offset, detail));

    public bool HasFault(SalvageFaultKind kind, SectionKind? section = null) =>
        faults.Exists(f => f.Kind == kind && (section is null || f.Section == section));

    /// <summary>One line per fault, then the section outcomes and table counts.</summary>
    public string Format()
    {
        var text = new System.Text.StringBuilder();
        foreach (var fault in faults)
            text.AppendLine(fault.ToString());
        for (int i = 0; i < outcomes.Length; i++)
        {
            if (outcomes[i] != SectionOutcome.Absent)
                text.AppendLine($"section {(SectionKind)i}: {outcomes[i]}");
        }
        text.AppendLine($"id0 records: {Id0RecordsRecovered} recovered, {(Id0RecordsStated is { } stated ? stated.ToString(System.Globalization.CultureInfo.InvariantCulture) : "unknown")} stated");
        foreach (var (table, count) in tableCounts)
            text.AppendLine($"{table}: {count}");
        return text.ToString();
    }
}
