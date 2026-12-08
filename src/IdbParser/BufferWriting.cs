using System.Buffers;

namespace IdbParser;

internal static class BufferWriting
{
    private const int ChunkSize = 1 << 16;

    public static void WriteBytes(IBufferWriter<byte> output, ReadOnlySpan<byte> bytes)
    {
        while (!bytes.IsEmpty)
        {
            var d = output.GetSpan(Math.Min(bytes.Length, ChunkSize));
            int n = Math.Min(bytes.Length, d.Length);
            bytes[..n].CopyTo(d);
            output.Advance(n);
            bytes = bytes[n..];
        }
    }

    public static void WriteZeros(IBufferWriter<byte> output, long count)
    {
        while (count > 0)
        {
            var d = output.GetSpan((int)Math.Min(count, ChunkSize));
            int n = (int)Math.Min(count, d.Length);
            d[..n].Clear();
            output.Advance(n);
            count -= n;
        }
    }
}
