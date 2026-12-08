namespace IdbParser;

internal sealed partial class SectionWriter
{
    public async ValueTask FlushAsync(CancellationToken cancellationToken)
    {
        if (file is null)
            return;
        if (spilled is not null)
        {
            for (long written = 0; written < spilledLength;)
            {
                int n = (int)Math.Min(spilledLength - written, 1 << 30);
                using var memory = new NativeMemoryManager(spilled, written, n);
                await RandomAccess.WriteAsync(file.SafeFileHandle, memory.Memory, written, cancellationToken).ConfigureAwait(false);
                written += n;
            }
            spilled.Dispose();
            spilled = null;
        }
        if (chunkUsed == 0)
            return;
        await RandomAccess.WriteAsync(file.SafeFileHandle, chunk.AsMemory(0, chunkUsed), length - chunkUsed, cancellationToken).ConfigureAwait(false);
        chunkUsed = 0;
    }
}
