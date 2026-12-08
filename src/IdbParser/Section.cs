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

    /// <summary>Records a sequential read of <paramref name="bytes"/>; see <see cref="MappedFile.CountSequentialRead"/>.</summary>
    internal void CountSequentialRead(long bytes) => mapping?.CountSequentialRead(bytes);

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
