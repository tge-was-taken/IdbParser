using System.Reflection;

namespace IdbParser.Tests;

/// <summary>Test settings from IDBPARSER_* environment variables, else from Directory.Build.props.user at build time.</summary>
/// <param name="SamplesFolder">Sample databases and .til files (IDBPARSER_SAMPLES).</param>
/// <param name="WorkFolder">Holds groundtruth/ and refs/ (IDBPARSER_WORK, default the parent of the samples folder).</param>
/// <param name="IdaTilFolder">til folder of an IDA 9.3 install (IDBPARSER_IDA_TIL).</param>
/// <param name="P5rMain">The p5r-main database (IDBPARSER_P5R_MAIN).</param>
internal sealed record TestConfig(string? SamplesFolder, string? WorkFolder, string? IdaTilFolder, string? P5rMain)
{
    public static readonly TestConfig Current = Load();

    private static TestConfig Load()
    {
        var built = typeof(TestConfig).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().ToList();

        string? Read(string variable, string property)
        {
            string? value = Environment.GetEnvironmentVariable(variable);
            if (string.IsNullOrEmpty(value))
                value = built.FirstOrDefault(a => a.Key == property)?.Value;
            return string.IsNullOrEmpty(value) ? null : Path.TrimEndingDirectorySeparator(Path.GetFullPath(value));
        }

        string? samples = Read("IDBPARSER_SAMPLES", "IdbParserSamples");
        string? work = Read("IDBPARSER_WORK", "IdbParserWork") ?? (samples is null ? null : Path.GetDirectoryName(samples));
        return new TestConfig(samples, work, Read("IDBPARSER_IDA_TIL", "IdbParserIdaTil"), Read("IDBPARSER_P5R_MAIN", "IdbParserP5rMain"));
    }
}
