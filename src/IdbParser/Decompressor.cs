using System.Buffers;
using System.IO.Compression;

namespace IdbParser;

internal interface IStreamDecoder
{
    OperationStatus Decompress(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed, out int written);
    void Reset();
}

internal readonly struct ZLibStreamDecoder(ZLibDecoder decoder) : IStreamDecoder
{
    public OperationStatus Decompress(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed, out int written) =>
        decoder.Decompress(source, destination, out consumed, out written);

    public void Reset() => decoder.Reset();
}

internal readonly struct ZstdStreamDecoder(ZstandardDecoder decoder) : IStreamDecoder
{
    public OperationStatus Decompress(ReadOnlySpan<byte> source, Span<byte> destination, out int consumed, out int written) =>
        decoder.Decompress(source, destination, out consumed, out written);

    public void Reset() => decoder.Reset();
}

internal static unsafe class Decompressor
{
    private const int MaxInputChunk = 1 << 30;
    private const int MaxOutputStep = 1 << 20;

    /// <summary>
    /// Decompresses from <paramref name="source"/> into <paramref name="writer"/> until
    /// <paramref name="expected"/> bytes are written, or until the stream ends when it is -1.
    /// </summary>
    /// <returns>Source bytes consumed.</returns>
    public static long Run<TDecoder>(TDecoder decoder, byte* source, long sourceLength, SectionWriter writer, long expected)
        where TDecoder : struct, IStreamDecoder
    {
        long consumed = 0, produced = 0;
        while (!Step(decoder, source, sourceLength, writer, expected, ref consumed, ref produced))
        {
            if (writer.NeedsFlush)
                writer.Flush();
        }
        return consumed;
    }

    /// <summary>
    /// One decoder call of at most 1 MiB of output. A finished frame followed by more input starts a
    /// new frame. The caller flushes <paramref name="writer"/> between steps when it needs it.
    /// </summary>
    /// <returns>True when the output is complete.</returns>
    public static bool Step<TDecoder>(TDecoder decoder, byte* source, long sourceLength, SectionWriter writer, long expected, ref long position, ref long produced)
        where TDecoder : struct, IStreamDecoder
    {
        if (expected >= 0 && produced >= expected)
            return true;
        var dst = writer.GetSpan();
        if (dst.Length > MaxOutputStep)
            dst = dst[..MaxOutputStep];
        if (expected >= 0 && dst.Length > expected - produced)
            dst = dst[..(int)(expected - produced)];
        int inLength = (int)Math.Min(sourceLength - position, MaxInputChunk);
        var status = decoder.Decompress(new ReadOnlySpan<byte>(source + position, inLength), dst, out int consumed, out int written);
        position += consumed;
        produced += written;
        writer.Advance(written);

        switch (status)
        {
            case OperationStatus.Done:
                if (expected < 0)
                    return true;
                if (produced < expected)
                {
                    if (position >= sourceLength)
                        throw new InvalidDataException($"compressed stream ended after {produced} of {expected} bytes");
                    decoder.Reset();
                }
                break;
            case OperationStatus.NeedMoreData:
                // The decoder may hold the last output bytes after taking all input.
                if (position >= sourceLength && (expected < 0 || produced < expected))
                    throw new InvalidDataException($"compressed stream truncated after {produced} bytes");
                break;
            case OperationStatus.InvalidData:
                throw new InvalidDataException($"invalid compressed data at input offset {position}");
        }

        if (consumed == 0 && written == 0 && status != OperationStatus.Done)
            throw new InvalidDataException($"decompressor stalled at input offset {position}");
        return expected >= 0 && produced >= expected;
    }
}
