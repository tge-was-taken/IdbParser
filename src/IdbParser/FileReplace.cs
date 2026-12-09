using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace IdbParser;

/// <summary>Renames a file over another, also when the target is open or memory mapped elsewhere.</summary>
internal static unsafe partial class FileReplace
{
    private const uint DeleteAccess = 0x10000;
    private const uint ShareAll = 7;
    private const uint OpenExisting = 3;
    private const int FileRenameInfoEx = 22;
    private const uint ReplaceIfExists = 1;
    private const uint PosixSemantics = 2;

    public static void Move(string source, string target)
    {
        // MoveFileEx (File.Move) cannot replace a mapped file; a POSIX rename can, as on Unix.
        if (OperatingSystem.IsWindows() && TryPosixRename(source, target))
            return;
        File.Move(source, target, overwrite: true);
    }

    // FILE_RENAME_INFO on 64-bit: u32 flags, HANDLE root at 8, u32 name length at 16, UTF-16 name at 20.
    private static bool TryPosixRename(string source, string target)
    {
        using var handle = new SafeFileHandle(CreateFileW(source, DeleteAccess, ShareAll, 0, OpenExisting, 0, 0), ownsHandle: true);
        if (handle.IsInvalid || IntPtr.Size != 8)
            return false;
        int nameBytes = target.Length * sizeof(char);
        int size = 24 + nameBytes;
        byte[] buffer = new byte[size];
        fixed (byte* info = buffer)
        fixed (char* name = target)
        {
            *(uint*)info = ReplaceIfExists | PosixSemantics;
            *(uint*)(info + 16) = (uint)nameBytes;
            Buffer.MemoryCopy(name, info + 20, nameBytes, nameBytes);
            return SetFileInformationByHandle(handle.DangerousGetHandle(), FileRenameInfoEx, info, (uint)size);
        }
    }

    [LibraryImport("kernel32", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileInformationByHandle(nint handle, int infoClass, void* info, uint size);
}
