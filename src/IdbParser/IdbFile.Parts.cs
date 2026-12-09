namespace IdbParser;

public sealed partial class IdbFile
{
    /// <summary>
    /// Writes each section to its own file in <paramref name="folder"/>, named like IDA's unpacked
    /// database (<c>name.id0</c>, <c>name.id1</c> ...). Existing files are not replaced. Returns the paths.
    /// </summary>
    public string[] UnpackTo(string folder, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default) =>
        PartFiles.UnpackAsync(this, folder, useAsync: false, progress, cancellationToken).GetAwaiter().GetResult();

    public async ValueTask<string[]> UnpackToAsync(string folder, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default) =>
        await PartFiles.UnpackAsync(this, folder, useAsync: true, progress, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Packs the part files in <paramref name="folder"/> into one database at <paramref name="outputPath"/>.
    /// The parts are those named like the output file, else the only set in the folder.
    /// </summary>
    public static void Pack(string folder, string outputPath, IdbPackOptions? options = null, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default) =>
        PartFiles.PackAsync(folder, outputPath, options ?? new IdbPackOptions(), useAsync: false, progress, cancellationToken).GetAwaiter().GetResult();

    public static async ValueTask PackAsync(string folder, string outputPath, IdbPackOptions? options = null, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default) =>
        await PartFiles.PackAsync(folder, outputPath, options ?? new IdbPackOptions(), useAsync: true, progress, cancellationToken).ConfigureAwait(false);
}
