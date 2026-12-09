#:property AllowUnsafeBlocks=true
// Runs a command N times and prints wall time, CPU time and peak RSS (wait4 rusage; peak working set
// on Windows) per run.
// usage: dotnet run measure.cs -- [-n RUNS] [--quiet] command [args...]
// Publish it (dotnet publish measure.cs) before measuring: posix_spawn shares the parent's memory until
// exec, so the parent's peak RSS is a floor for the child's (about 4 MiB for the AOT build).
using System.Diagnostics;
using System.Runtime.InteropServices;

int runs = 1;
bool quiet = false;
int first = 0;
while (first < args.Length && args[first].StartsWith('-'))
{
    if (args[first] == "-n")
        runs = int.Parse(args[++first]);
    else if (args[first] == "--quiet")
        quiet = true;
    first++;
}
if (first >= args.Length)
{
    Console.Error.WriteLine("usage: measure.cs [-n RUNS] [--quiet] command [args...]");
    return 2;
}
string[] command = args[first..];
var results = new List<Run>();
for (int i = 0; i < runs; i++)
{
    var run = Spawn.Execute(command, quiet);
    results.Add(run);
    Console.WriteLine($"run {i + 1}: exit {run.Exit}, wall {run.WallMs:F0} ms, user {run.UserMs:F0} ms, sys {run.SysMs:F0} ms, peak RSS {run.MaxRssKiB / 1024.0:F1} MiB");
}
if (runs > 1)
{
    var walls = results.Select(r => r.WallMs).Order().ToArray();
    Console.WriteLine($"min wall {walls[0]:F0} ms, median {walls[walls.Length / 2]:F0} ms, max peak RSS {results.Max(r => r.MaxRssKiB) / 1024.0:F1} MiB");
}
return results.All(r => r.Exit == 0) ? 0 : 1;

internal readonly record struct Run(int Exit, double WallMs, double UserMs, double SysMs, long MaxRssKiB);

internal static unsafe partial class Spawn
{
    // PROCESS_MEMORY_COUNTERS: cb, PageFaultCount, then PeakWorkingSetSize and 7 more sizes.
    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryCounters
    {
        public uint Size, PageFaultCount;
        public nuint PeakWorkingSetSize;
        public fixed ulong Rest[7];
    }

    [LibraryImport("kernel32", EntryPoint = "K32GetProcessMemoryInfo", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessMemoryInfo(nint process, out MemoryCounters counters, uint size);

    private static Run ExecuteWindows(string[] command, bool quiet)
    {
        var start = new ProcessStartInfo(command[0], command[1..]) { RedirectStandardOutput = quiet };
        var clock = Stopwatch.StartNew();
        using var process = Process.Start(start) ?? throw new InvalidOperationException($"cannot start {command[0]}");
        if (quiet)
            process.StandardOutput.BaseStream.CopyTo(Stream.Null);
        process.WaitForExit();
        double wall = clock.Elapsed.TotalMilliseconds;
        if (!GetProcessMemoryInfo(process.Handle, out var counters, (uint)sizeof(MemoryCounters)))
            throw new InvalidOperationException($"{nameof(GetProcessMemoryInfo)} failed: {Marshal.GetLastPInvokeError()}");
        return new Run(process.ExitCode, wall, process.UserProcessorTime.TotalMilliseconds, process.PrivilegedProcessorTime.TotalMilliseconds,
            (long)counters.PeakWorkingSetSize / 1024);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RUsage
    {
        public long UserSec, UserUsec, SysSec, SysUsec;
        public long MaxRss;
        public fixed long Rest[13];
    }

    [LibraryImport("libc", SetLastError = true)]
    private static partial int posix_spawnp(out int pid, byte* file, nint fileActions, nint attributes, byte** argv, byte** envp);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int wait4(int pid, out int status, int options, out RUsage usage);

    [LibraryImport("libc")]
    private static partial int open(byte* path, int flags);

    [LibraryImport("libc")]
    private static partial int posix_spawn_file_actions_init(nint actions);

    [LibraryImport("libc")]
    private static partial int posix_spawn_file_actions_addopen(nint actions, int fd, byte* path, int flags, int mode);

    public static Run Execute(string[] command, bool quiet)
    {
        if (OperatingSystem.IsWindows())
            return ExecuteWindows(command, quiet);
        var argv = new byte*[command.Length + 1];
        for (int i = 0; i < command.Length; i++)
            argv[i] = (byte*)Marshal.StringToCoTaskMemUTF8(command[i]);
        byte** environ = *(byte***)NativeLibrary.GetExport(NativeLibrary.Load("libc.so.6"), "environ");
        nint actions = 0;
        if (quiet)
        {
            actions = Marshal.AllocHGlobal(256);
            posix_spawn_file_actions_init(actions);
            fixed (byte* devNull = "/dev/null"u8)
                posix_spawn_file_actions_addopen(actions, 1, devNull, 1, 0);
        }
        var clock = Stopwatch.StartNew();
        int pid;
        int error;
        fixed (byte** argvPointer = argv)
            error = posix_spawnp(out pid, argv[0], actions, 0, argvPointer, environ);
        if (error != 0)
            throw new InvalidOperationException($"{nameof(posix_spawnp)} failed: {error}");
        if (wait4(pid, out int status, 0, out var usage) < 0)
            throw new InvalidOperationException($"{nameof(wait4)} failed: {Marshal.GetLastPInvokeError()}");
        double wall = clock.Elapsed.TotalMilliseconds;
        int exit = (status & 0x7F) == 0 ? (status >> 8) & 0xFF : 128 + (status & 0x7F);
        return new Run(exit, wall, usage.UserSec * 1e3 + usage.UserUsec / 1e3, usage.SysSec * 1e3 + usage.SysUsec / 1e3, usage.MaxRss);
    }
}
