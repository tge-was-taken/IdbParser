namespace IdbParser;

public sealed record IdbOpenOptions
{
    public static IdbOpenOptions Default { get; } = new();

    /// <summary>
    /// Decompressed sections up to this size are held in native memory; larger ones go to a
    /// temporary file that is memory mapped, so the OS can drop clean pages under pressure.
    /// </summary>
    public long InMemoryLimit { get; init; } = 32L << 20;

    /// <summary>
    /// After this many bytes of a memory mapped section were read, its pages are dropped from the process's
    /// resident set. The OS keeps them in its file cache and maps them again on the next access, so a scan of
    /// a large database stays small in RSS, at the cost of system time for unmapping and refaults (a 3.1 GB
    /// database walk: 77 MiB instead of 2.2 GiB, 30% slower). 0 never drops them.
    /// </summary>
    public long PageReleaseInterval { get; init; } = 64L << 20;

    /// <summary>Folder for decompressed section files; null uses the system temp folder.</summary>
    public string? TempDirectory { get; init; }

    /// <summary>
    /// Base TILs searched, in order, for names a local type edit uses that are no local types; IDA copies
    /// such types into the local types. The caller keeps them open while the database is used.
    /// </summary>
    public IReadOnlyList<Til.TilFile>? BaseTils { get; init; }

    /// <summary>
    /// When <see cref="BaseTils"/> is null: folder (subfolders searched too) with the TILs the database's
    /// TIL header names as bases, e.g. IDA's til folder. They are opened on the first type edit.
    /// </summary>
    public string? TilDirectory { get; init; }
}
