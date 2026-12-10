using System.Runtime.InteropServices;
using System.Text;

namespace IdbParser.Native;

internal enum Status
{
    Ok = 0,
    End = 1,
    NotFound = 2,
    Argument = 3,
    Handle = 4,
    IO = 5,
    Format = 6,
    Unsupported = 7,
    State = 8,
    Internal = 9,
}

internal sealed class HandleException(string message) : Exception(message);

/// <summary>Thread-local message of the last failed call, kept in native memory for idb_last_error.</summary>
internal static unsafe class Errors
{
    [ThreadStatic]
    private static byte* lastError;

    public static byte* LastError => lastError;

    public static Status Fail(Exception error) => Fail(GetStatus(error), error.Message);

    public static Status Fail(Status status, string message)
    {
        NativeMemory.Free(lastError);
        lastError = Utf8.Allocate(message, out _);
        return status;
    }

    private static Status GetStatus(Exception error) => error switch
    {
        HandleException or ObjectDisposedException => Status.Handle,
        KeyNotFoundException => Status.NotFound,
        ArgumentException => Status.Argument,
        InvalidDataException or DecoderFallbackException or FormatException => Status.Format,
        IOException or UnauthorizedAccessException => Status.IO,
        NotSupportedException => Status.Unsupported,
        InvalidOperationException => Status.State,
        _ => Status.Internal,
    };
}
