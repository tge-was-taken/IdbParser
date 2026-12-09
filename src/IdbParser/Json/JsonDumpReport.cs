namespace IdbParser.Json;

/// <summary>One section that could not be decoded, with the reason. The dump keeps going without it.</summary>
/// <param name="Section">Name of the section field in the output, e.g. "id1".</param>
/// <param name="Error">Message of the exception that stopped it.</param>
public readonly record struct JsonDumpFailure(string Section, string Error);

/// <summary>Records written per section, total bytes written and the sections that failed.</summary>
public sealed class JsonDumpReport
{
    private readonly Dictionary<string, long> counts = [];
    private readonly List<JsonDumpFailure> failures = [];

    /// <summary>Bytes written to the output stream, including structural JSON. Valid after the dump returns.</summary>
    public long BytesWritten { get; internal set; }

    /// <summary>Sections that could not be decoded, in the order they were attempted.</summary>
    public IReadOnlyList<JsonDumpFailure> Failures => failures;

    /// <summary>Record counts by section name, e.g. "id0", "netnodes", "database.functions".</summary>
    public IReadOnlyDictionary<string, long> Counts => counts;

    public long this[string section] => counts.TryGetValue(section, out long value) ? value : 0;

    internal void Add(string section, long count) => counts[section] = this[section] + count;

    internal void AddFailure(string section, Exception error) => failures.Add(new JsonDumpFailure(section, error.Message));
}
