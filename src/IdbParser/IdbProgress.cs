namespace IdbParser;

public enum IdbStage : byte
{
    /// <summary>Copying a stream input to a temporary file; bytes.</summary>
    Spool,

    /// <summary>Decompressing sections; compressed input bytes.</summary>
    Decompress,

    /// <summary>Writing a database; uncompressed section bytes.</summary>
    Write,

    /// <summary>Computing CRC32 values; bytes.</summary>
    Checksum,

    /// <summary>Walking ID0 pages; pages.</summary>
    Scan,
}

/// <summary>
/// Progress of a long operation. Within one stage <see cref="Completed"/> never decreases and ends at
/// <see cref="Total"/>; stages of one operation come in enum order. Total is -1 when unknown.
/// </summary>
public readonly record struct IdbProgress(IdbStage Stage, long Completed, long Total);

/// <summary>Reports at most about a thousand monotonic updates per stage.</summary>
internal struct ProgressReporter
{
    private const int Updates = 1000;

    private readonly IProgress<IdbProgress>? progress;
    private readonly IdbStage stage;
    private readonly long total;
    private readonly long step;
    private long last;

    public ProgressReporter(IProgress<IdbProgress>? progress, IdbStage stage, long total)
    {
        this.progress = progress;
        this.stage = stage;
        this.total = total;
        step = Math.Max(total / Updates, 1);
        last = -1;
        Report(0);
    }

    public void Report(long completed)
    {
        if (progress is null)
            return;
        if (total >= 0)
            completed = Math.Min(completed, total);
        if (completed <= last || (last >= 0 && completed - last < step && completed != total))
            return;
        last = completed;
        progress.Report(new IdbProgress(stage, completed, total));
    }

    public void Finish()
    {
        if (total >= 0)
            Report(total);
    }
}
