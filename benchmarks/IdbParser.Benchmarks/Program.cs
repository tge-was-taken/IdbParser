using BenchmarkDotNet.Running;

// The out-of-process toolchain does not know net11.0 yet, so benchmarks run in process.
string[] arguments = args.Contains("--inProcess") ? args : [.. args, "--inProcess"];
BenchmarkSwitcher.FromAssembly(typeof(ReadBenchmarks).Assembly).Run(arguments);
