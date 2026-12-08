namespace IdbParser;

// Async members live outside the unsafe part of the class: they only call its sync step methods.
public sealed partial class IdbFile
{
    /// <summary>Opens the file and decompresses every compressed section to memory or temporary files.</summary>
    public static async ValueTask<IdbFile> OpenAsync(string path, IdbOpenOptions? options = null, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        var idb = Open(path, options);
        return await LoadAfterOpenAsync(idb, progress, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// <see cref="Open(Stream, IdbOpenOptions?, IProgress{IdbProgress}?, CancellationToken)"/> with async
    /// copying, then decompresses every compressed section like <see cref="OpenAsync(string, IdbOpenOptions?, IProgress{IdbProgress}?, CancellationToken)"/>.
    /// </summary>
    public static async ValueTask<IdbFile> OpenAsync(Stream stream, IdbOpenOptions? options = null, IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        options ??= IdbOpenOptions.Default;
        if (stream is FileStream { CanSeek: true, CanRead: true } fileStream)
        {
            var mapped = Create(fileStream.Name, MappedFile.Open(fileStream, leaveOpen: true), options, isSpooled: false);
            return await LoadAfterOpenAsync(mapped, progress, cancellationToken).ConfigureAwait(false);
        }
        var spool = SectionWriter.CreateTempFile(options.TempDirectory, "idb", asynchronous: true);
        try
        {
            var buffer = new byte[SpoolChunk];
            var reporter = new ProgressReporter(progress, IdbStage.Spool, GetRemaining(stream));
            long done = 0;
            while (true)
            {
                int n = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (n == 0)
                    break;
                await RandomAccess.WriteAsync(spool.SafeFileHandle, buffer.AsMemory(0, n), done, cancellationToken).ConfigureAwait(false);
                done += n;
                reporter.Report(done);
            }
            reporter.Finish();
        }
        catch
        {
            await spool.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        var idb = Create(spool.Name, MappedFile.Open(spool), options, isSpooled: true);
        return await LoadAfterOpenAsync(idb, progress, cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask<IdbFile> LoadAfterOpenAsync(IdbFile idb, IProgress<IdbProgress>? progress, CancellationToken cancellationToken)
    {
        try
        {
            await idb.LoadSectionsAsync(progress, cancellationToken).ConfigureAwait(false);
            return idb;
        }
        catch
        {
            idb.Dispose();
            throw;
        }
    }

    /// <inheritdoc cref="LoadSections(IProgress{IdbProgress}?, CancellationToken)"/>
    public ValueTask LoadSectionsAsync(IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default) =>
        LoadSectionsAsync(SectionMask.All, progress, cancellationToken);

    internal ValueTask LoadSectionsAsync(SectionMask mask, IProgress<IdbProgress>? progress, CancellationToken cancellationToken) =>
        HasPendingLoads(mask) ? LoadPendingAsync(mask, progress, cancellationToken) : ValueTask.CompletedTask;

    private async ValueTask LoadPendingAsync(SectionMask mask, IProgress<IdbProgress>? progress, CancellationToken cancellationToken)
    {
        await loadLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var reporter = new ProgressReporter(progress, IdbStage.Decompress, GetLoadTotal(mask));
            long done = 0;
            for (int i = 0; i < IdbHeader.SectionCount; i++)
            {
                if ((mask & SectionMasks.Of((SectionKind)i)) == 0)
                    continue;
                while (BeginLoad((SectionKind)i, asynchronous: true) is { } load)
                {
                    try
                    {
                        while (true)
                        {
                            cancellationToken.ThrowIfCancellationRequested();
                            if (load.Writer.NeedsFlush)
                                await load.Writer.FlushAsync(cancellationToken).ConfigureAwait(false);
                            if (load.IsDone)
                                break;
                            load.Step();
                            reporter.Report(done + load.Consumed);
                        }
                        await load.Writer.FlushAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch
                    {
                        AbortLoad(load);
                        throw;
                    }
                    done += load.Consumed;
                    EndLoad(load);
                }
            }
            reporter.Finish();
        }
        finally
        {
            loadLock.Release();
        }
    }

    /// <inheritdoc cref="VerifyChecksums"/>
    public async ValueTask<ChecksumResult[]> VerifyChecksumsAsync(IProgress<IdbProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (Header.Version == HeaderVersion.V910)
            await LoadSectionsAsync(progress, cancellationToken).ConfigureAwait(false);
        return ComputeChecksums(progress, cancellationToken);
    }
}
