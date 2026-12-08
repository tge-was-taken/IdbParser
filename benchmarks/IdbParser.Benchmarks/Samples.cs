/// <summary>Sample databases from the work folder (IDBPARSER_WORK or ~/.local/state/idbparser-work).</summary>
internal static class Samples
{
    private static readonly string WorkFolder =
        Environment.GetEnvironmentVariable("IDBPARSER_WORK")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local/state/idbparser-work");

    public static string Get(string name)
    {
        string path = Path.Combine(WorkFolder, "samples", name);
        return File.Exists(path) ? path : throw new FileNotFoundException("sample not found", path);
    }
}
