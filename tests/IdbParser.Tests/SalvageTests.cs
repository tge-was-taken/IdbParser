namespace IdbParser.Tests;

public class SalvageTests
{
    public static IEnumerable<CorruptFixture> Fixtures() => CorruptFixtures.All();

    // Writes every damaged fixture to IDBPARSER_CORRUPT_OUT for the IDA survey; skips when it is unset.
    [Test]
    public async Task WriteFixtures()
    {
        string? folder = Environment.GetEnvironmentVariable("IDBPARSER_CORRUPT_OUT");
        if (string.IsNullOrEmpty(folder))
            Skip.Test("IDBPARSER_CORRUPT_OUT is not set");
        Directory.CreateDirectory(folder!);
        int count = 0;
        foreach (var fixture in CorruptFixtures.All())
        {
            File.WriteAllBytes(Path.Combine(folder!, fixture.Name + ".i64"), fixture.Create());
            count++;
        }
        await Assert.That(count).IsGreaterThan(0);
    }
}
