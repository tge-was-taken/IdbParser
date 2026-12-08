using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace IdbParser.Native;

internal static unsafe partial class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "idb_version")]
    public static byte* GetVersion() => (byte*)Unsafe.AsPointer(ref MemoryMarshal.GetReference("0.1.0\0"u8));

    [UnmanagedCallersOnly(EntryPoint = "idb_last_error")]
    public static byte* GetLastError() => Errors.LastError is null ? (byte*)Unsafe.AsPointer(ref MemoryMarshal.GetReference("\0"u8)) : Errors.LastError;

    [UnmanagedCallersOnly(EntryPoint = "idb_free")]
    public static void Free(void* memory) => NativeMemory.Free(memory);

    [UnmanagedCallersOnly(EntryPoint = "idb_open")]
    public static Status Open(byte* path, OpenOptions* options, nint* db)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(db);
            *db = 0;
            var openOptions = IdbOpenOptions.Default;
            if (options is not null)
            {
                openOptions = openOptions with
                {
                    InMemoryLimit = options->InMemoryLimit < 0 ? openOptions.InMemoryLimit : options->InMemoryLimit,
                    PageReleaseInterval = options->PageReleaseInterval < 0 ? openOptions.PageReleaseInterval : options->PageReleaseInterval,
                    TempDirectory = Utf8.GetStringOrNull(options->TempDirectory),
                    TilDirectory = Utf8.GetStringOrNull(options->TilDirectory),
                };
            }
            var file = IdbFile.Open(Utf8.GetString(path), openOptions);
            *db = Handles.Add(new NativeDatabase(file));
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_close")]
    public static Status Close(nint db)
    {
        try
        {
            Handles.Remove<NativeDatabase>(db).Dispose();
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_write")]
    public static Status Write(nint db, byte* path, WriteOptions* options)
    {
        try
        {
            var file = Handles.Get<NativeDatabase>(db).File;
            var writeOptions = new IdbWriteOptions();
            if (options is not null)
            {
                writeOptions = writeOptions with
                {
                    Compression = options->Compression < 0 ? null : (SectionCompression)options->Compression,
                    ZlibLevel = options->ZlibLevel < 0 ? writeOptions.ZlibLevel : options->ZlibLevel,
                    ZstdLevel = options->ZstdLevel < 0 ? writeOptions.ZstdLevel : options->ZstdLevel,
                    Reencode = options->Reencode != 0,
                    RebuildId0 = options->RebuildId0 != 0,
                };
            }
            IdbWriter.Write(file, Utf8.GetString(path), writeOptions);
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_cursor_free")]
    public static Status FreeCursor(nint cursor)
    {
        try
        {
            Handles.Remove<Cursor>(cursor).Dispose();
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_info")]
    public static Status GetInfo(nint db, InfoRecord* output)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(output);
            var file = Handles.Get<NativeDatabase>(db).File;
            var info = file.Info;
            var present = InfoFields.None;
            ulong Take(ulong? value, InfoFields field)
            {
                if (value is null)
                    return 0;
                present |= field;
                return value.Value;
            }
            *output = new InfoRecord
            {
                RootNodeId = info.RootNodeId,
                ImageBase = Take(info.ImageBase, InfoFields.ImageBase),
                InputFileSize = Take(info.InputFileSize, InfoFields.InputSize),
                DatabaseVersion = Take(info.DatabaseVersion, InfoFields.DatabaseVersion),
                CreationTime = Take(info.CreationTime, InfoFields.CreationTime),
                MinEa = Take(info.MinEa, InfoFields.MinEa),
                MaxEa = Take(info.MaxEa, InfoFields.MaxEa),
                StartEa = Take(info.StartEa, InfoFields.StartEa),
                MainEa = Take(info.MainEa, InfoFields.MainEa),
                NetDelta = info.NetDelta,
                InputCrc32 = (uint)Take(info.InputCrc32, InfoFields.InputCrc32),
                Lflags = (uint)Take(info.Lflags, InfoFields.Lflags),
                AppBitness = info.AppBitness,
                WordSize = file.Header.WordSize,
                InfoVersion = info.InfoVersion,
                HeaderVersion = (ushort)file.Header.Version,
                IsBigEndian = info.IsBigEndian ? (byte)1 : (byte)0,
            };
            output->Present = present;
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_info_string")]
    public static Status GetInfoString(nint db, int which, byte** text)
    {
        try
        {
            var file = Handles.Get<NativeDatabase>(db).File;
            var info = file.Info;
            string? value = (InfoString)which switch
            {
                InfoString.Path => file.Path,
                InfoString.Processor => info.Processor,
                InfoString.IdaVersion => info.IdaVersion,
                InfoString.InputPath => info.InputPath,
                InfoString.FileFormat => info.FileFormatName,
                InfoString.InputMd5 => info.InputMd5 is { } md5 ? Convert.ToHexStringLower(md5) : null,
                InfoString.InputSha256 => info.InputSha256 is { } sha ? Convert.ToHexStringLower(sha) : null,
                _ => throw new ArgumentOutOfRangeException(nameof(which)),
            };
            return Utf8.Return(value, text);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }
}
