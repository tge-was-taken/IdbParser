namespace IdbParser;

public sealed record IdbOpenOptions
{
    public static IdbOpenOptions Default { get; } = new();

    /// <summary>
    /// Decompressed sections up to this size are held in native memory; larger ones go to a
    /// temporary file that is memory mapped, so the OS can drop clean pages under pressure.
    /// </summary>
    public long InMemoryLimit { get; init; } = 32L << 20;

    /// <summary>Folder for decompressed section files; null uses the system temp folder.</summary>
    public string? TempDirectory { get; init; }
}
