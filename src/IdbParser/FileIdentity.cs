using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace IdbParser;

/// <summary>Tells whether two paths name the same file: same full path, symlink target or file id (hard links).</summary>
internal static unsafe partial class FileIdentity
{
    public static bool IsSameFile(string a, string b)
    {
        string fullA = ResolveLinks(Path.GetFullPath(a));
        string fullB = ResolveLinks(Path.GetFullPath(b));
        var comparison = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(fullA, fullB, comparison))
            return true;
        if (!File.Exists(fullA) || !File.Exists(fullB))
            return false;
        return TryGetId(fullA, out var idA) && TryGetId(fullB, out var idB) && idA == idB;
    }

    private static string ResolveLinks(string path)
    {
        try
        {
            var target = File.ResolveLinkTarget(path, returnFinalTarget: true);
            return target is null ? path : Path.GetFullPath(target.FullName);
        }
        catch (IOException)
        {
            return path;
        }
    }

    private static bool TryGetId(string path, out (ulong Device, ulong Index) id)
    {
        id = default;
        if (OperatingSystem.IsWindows())
            return TryGetWindowsId(path, out id);
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return false;
        // struct stat: Linux (x64, arm64) u64 st_dev at 0; macOS i32 st_dev at 0. st_ino is a u64 at 8 on both.
        // macOS x64 exports that 64-bit inode layout as stat$INODE64; plain stat there has a 32-bit st_ino.
        byte* buffer = stackalloc byte[512];
        bool macX64 = OperatingSystem.IsMacOS() && RuntimeInformation.ProcessArchitecture == Architecture.X64;
        if ((macX64 ? StatInode64(path, buffer) : Stat(path, buffer)) != 0)
            return false;
        var bytes = new ReadOnlySpan<byte>(buffer, 16);
        ulong device = OperatingSystem.IsMacOS() ? BinaryPrimitives.ReadUInt32LittleEndian(bytes) : BinaryPrimitives.ReadUInt64LittleEndian(bytes);
        id = (device, BinaryPrimitives.ReadUInt64LittleEndian(bytes[8..]));
        return true;
    }

    // BY_HANDLE_FILE_INFORMATION: volume serial at 28, file index high at 44 and low at 48.
    private static bool TryGetWindowsId(string path, out (ulong Device, ulong Index) id)
    {
        id = default;
        using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        byte* info = stackalloc byte[52];
        if (!GetFileInformationByHandle(handle.DangerousGetHandle(), info))
            return false;
        var bytes = new ReadOnlySpan<byte>(info, 52);
        id = (BinaryPrimitives.ReadUInt32LittleEndian(bytes[28..]),
            (ulong)BinaryPrimitives.ReadUInt32LittleEndian(bytes[44..]) << 32 | BinaryPrimitives.ReadUInt32LittleEndian(bytes[48..]));
        return true;
    }

    [LibraryImport("libc", EntryPoint = "stat", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Stat(string path, byte* buffer);

    [LibraryImport("libc", EntryPoint = "stat$INODE64", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int StatInode64(string path, byte* buffer);

    [LibraryImport("kernel32", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(nint handle, byte* info);
}
