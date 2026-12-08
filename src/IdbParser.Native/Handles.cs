using System.Collections.Concurrent;

namespace IdbParser.Native;

/// <summary>
/// Maps the opaque pointers handed to C to objects. Values are never reused, so a stale or
/// foreign pointer fails the lookup instead of reaching freed memory.
/// </summary>
internal static class Handles
{
    private static readonly ConcurrentDictionary<nint, object> table = new();
    private static long last;

    public static nint Add(object value)
    {
        nint handle = (nint)Interlocked.Increment(ref last);
        table[handle] = value;
        return handle;
    }

    public static T Get<T>(nint handle) where T : class =>
        table.TryGetValue(handle, out object? value) && value is T typed ? typed : throw new HandleException($"invalid {typeof(T).Name} handle 0x{handle:X}");

    public static T Remove<T>(nint handle) where T : class
    {
        var value = Get<T>(handle);
        table.TryRemove(handle, out _);
        return value;
    }
}
