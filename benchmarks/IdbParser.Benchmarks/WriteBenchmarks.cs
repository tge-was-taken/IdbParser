using BenchmarkDotNet.Attributes;
using IdbParser;

[MemoryDiagnoser]
public class WriteBenchmarks
{
    private IdbFile file = null!;
    private string output = "";

    [Params("np_u.exe.i64", "default.exe.idb")]
    public string Sample { get; set; } = "";

    [GlobalSetup]
    public void Setup()
    {
        file = IdbFile.Open(Samples.Get(Sample));
        output = Path.Combine(Path.GetTempPath(), $"idbparser-bench-{Environment.ProcessId}{Path.GetExtension(Sample)}");
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        file.Dispose();
        File.Delete(output);
    }

    [Benchmark]
    public void Copy() => IdbWriter.Write(file, output);

    [Benchmark]
    public void Reencode() => IdbWriter.Write(file, output, new IdbWriteOptions { Reencode = true });

    [Benchmark]
    public void Rebuild() => IdbWriter.Write(file, output, new IdbWriteOptions { RebuildId0 = true });
}
