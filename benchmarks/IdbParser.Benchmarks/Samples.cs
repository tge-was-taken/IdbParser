using System.Reflection;

/// <summary>Sample databases from IDBPARSER_SAMPLES, else IdbParserSamples in Directory.Build.props.user.</summary>
internal static class Samples
{
    private static readonly string? Folder = GetFolder();

    private static string? GetFolder()
    {
        string? value = Environment.GetEnvironmentVariable("IDBPARSER_SAMPLES");
        if (string.IsNullOrEmpty(value))
            value = typeof(Samples).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().FirstOrDefault(a => a.Key == "IdbParserSamples")?.Value;
        return string.IsNullOrEmpty(value) ? null : value;
    }

    public static string Get(string name)
    {
        string path = Path.Combine(Folder ?? throw new InvalidOperationException("IDBPARSER_SAMPLES is not set"), name);
        return File.Exists(path) ? path : throw new FileNotFoundException("sample not found", path);
    }
}
