namespace IdbParser;

/// <summary>
/// Uncompressed bytes of one section. Spans returned here point into mapped or native memory
/// and are valid until the owning <see cref="IdbFile"/> is disposed.
/// </summary>
public sealed unsafe class Section
{
    private readonly byte* data;
    private readonly MappedFile? mapping;

    internal Section(SectionKind kind, byte* data, long length, MappedFile? mapping)
    {
        Kind = kind;
        this.data = data;
        Length = length;
        this.mapping = mapping;
    }

    public SectionKind Kind { get; }
    public long Length { get; }

    internal byte* Pointer => data;

    /// <summary>Drops the pages of the file mapping that holds this section from the resident set; no effect on native memory.</summary>
    internal void ReleaseMappedPages() => mapping?.Release();

    /// <summary>The section is memory mapped from a file and its pages are released after reads.</summary>
    internal bool CanRelease => mapping is { ReleaseInterval: > 0 };

    /// <summary>Times the pages of the mapping were released.</summary>
    internal long ReleaseCount => mapping?.ReleaseCount ?? 0;

    /// <summary>Records <paramref name="bytes"/> newly read from the mapping; see <see cref="MappedFile.CountRead"/>.</summary>
    internal void CountRead(long bytes) => mapping?.CountRead(bytes);

    public ReadOnlySpan<byte> GetSpan(long offset, int length)
    {
        if ((ulong)offset > (ulong)Length || (ulong)length > (ulong)(Length - offset))
            ThrowOutOfRange(offset, length);
        return new ReadOnlySpan<byte>(data + offset, length);
    }

    /// <summary>The whole section; throws if it is 2 GiB or larger.</summary>
    public ReadOnlySpan<byte> AsSpan()
    {
        if (Length > int.MaxValue)
            throw new InvalidOperationException($"{Kind} section is {Length} bytes, too large for one span");
        return new ReadOnlySpan<byte>(data, (int)Length);
    }

    private void ThrowOutOfRange(long offset, int length) =>
        throw new InvalidDataException($"{Kind}: range 0x{offset:X}+0x{length:X} outside section of 0x{Length:X} bytes");
}
