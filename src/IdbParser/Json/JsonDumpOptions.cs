namespace IdbParser.Json;

/// <summary>Sections of the JSON dump to include. Combine with bitwise or; <see cref="All"/> is every bit.</summary>
[Flags]
public enum JsonDumpSection : uint
{
    None = 0,

    /// <summary>File header and the database info summary.</summary>
    Header = 1u << 0,

    /// <summary>File layout regions.</summary>
    Sections = 1u << 1,

    /// <summary>ID0 B-tree header and pages.</summary>
    Id0 = 1u << 2,

    /// <summary>Netnodes and their records.</summary>
    Netnodes = 1u << 3,

    /// <summary>ID1 flag ranges.</summary>
    Id1 = 1u << 4,


    /// <summary>ID2 sparse entries.</summary>
    Id2 = 1u << 5,

    /// <summary>NAM section header and address orders.</summary>
    Nam = 1u << 6,

    /// <summary>TIL header, types, symbols and macros.</summary>
    Til = 1u << 7,

    /// <summary>Segment records.</summary>
    Seg = 1u << 8,

    /// <summary>Typed tables: functions, names, comments, flags, entries, imports, segments and types.</summary>
    Database = 1u << 9,

    All = Header | Sections | Id0 | Netnodes | Id1 | Id2 | Nam | Til | Seg | Database,
}

/// <summary>How stored bytes that have no typed form are written.</summary>
public enum JsonRawFormat : byte
{
    /// <summary>Lowercase hex of the stored bytes.</summary>
    Hex,

    /// <summary>Standard base64 of the stored bytes.</summary>
    Base64,

    /// <summary>Omit raw bytes; records carry only their typed fields.</summary>
    None,
}

/// <summary>What a JSON dump includes and how it is formatted. Parsed once, passed to every write.</summary>
public sealed record JsonDumpOptions
{
    /// <summary>Sections to include.</summary>
    public JsonDumpSection Sections { get; init; } = JsonDumpSection.All;

    /// <summary>Format of byte strings that have no typed form.</summary>
    public JsonRawFormat RawFormat { get; init; } = JsonRawFormat.Hex;

    /// <summary>Whether the writer indents the output.</summary>
    public bool Indented { get; init; }

    /// <summary>Include header, sections, ID0 pages, netnodes, ID1, ID2, NAM, TIL, segments and the typed tables.</summary>
    public static JsonDumpOptions Default { get; } = new();
}
