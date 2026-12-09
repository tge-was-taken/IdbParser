using IdbParser.Salvage;
using static IdbParser.Salvage.SalvageFaultKind;

namespace IdbParser.Tests;

public class SalvageTests
{
    public static IEnumerable<CorruptFixture> Fixtures() => CorruptFixtures.All();

    public static IEnumerable<string> Bases() => CorruptFixtures.Bases();

    private static readonly (long Records, long Functions, long Names, long Types) BaseCounts = (1557, 18, 62, 6);

    // One fault each fixture must report; null means the damage parses as valid data (IDA loads it too).
    private static readonly Dictionary<string, (SalvageFaultKind Kind, SectionKind? Section)?> ExpectedFaults = new()
    {
        ["u-bad-crc"] = (ChecksumMismatch, null),
        ["u-bad-id0-magic"] = (BadMagic, SectionKind.Id0),
        ["u-bad-magic"] = (BadMagic, null),
        ["u-bad-signature"] = (BadHeaderField, null),
        ["uc-bad-id0-magic"] = (BadMagic, SectionKind.Id0),
        ["uc-bad-id1-magic"] = (BadMagic, SectionKind.Id1),
        ["uc-bad-id2-magic"] = (BadMagic, SectionKind.Id2),
        ["uc-bad-til-magic"] = (BadMagic, SectionKind.Til),
        ["uc-id0-child-outside"] = (BadRecord, SectionKind.Id0),
        ["uc-id0-entry-count"] = (BadPage, SectionKind.Id0),
        ["uc-id0-free-pointer"] = (BadHeaderField, SectionKind.Id0),
        ["uc-id0-header-zeroed"] = (BadMagic, SectionKind.Id0),
        ["uc-id0-indent-past-key"] = (BadRecord, SectionKind.Id0),
        ["uc-id0-leaf-type"] = (BadPage, SectionKind.Id0),
        ["uc-id0-page-zeroed"] = (RecordsLost, SectionKind.Id0),
        ["uc-id0-record-past-page"] = (BadRecord, SectionKind.Id0),
        ["uc-id0-root-outside"] = (BadHeaderField, SectionKind.Id0),
        ["uc-id0-root-zeroed"] = (RecordsLost, SectionKind.Id0),
        ["uc-id2-entry-garbage"] = (Truncated, SectionKind.Id2),
        ["uc-id2-no-terminator"] = (Truncated, SectionKind.Id2),
        ["uc-id2-range-count"] = (BadHeaderField, SectionKind.Id2),
        ["uc-id2-range-garbage"] = (BadEntry, SectionKind.Id2),
        ["uc-nam-count"] = (BadHeaderField, SectionKind.Nam),
        ["uc-nam-magic"] = (BadMagic, SectionKind.Nam),
        ["uc-nam-page-count"] = (BadSectionHeader, SectionKind.Nam),
        ["uc-nam-unsorted"] = (Inconsistent, SectionKind.Nam),
        ["uc-til-format"] = (BadHeaderField, SectionKind.Til),
        ["uc-til-macro-bucket"] = (BadEntry, SectionKind.Til),
        ["uc-til-type-count"] = (BadEntry, SectionKind.Til),
        ["uc-til-type-length"] = (BadEntry, SectionKind.Til),
        ["uc-til-type-string"] = null,
        ["uc-x-func-no-chunk"] = (Inconsistent, SectionKind.Id1),
        ["uc-x-id1-past-max"] = (Inconsistent, SectionKind.Id1),
        ["uc-x-nam-orphan"] = (BadSectionHeader, SectionKind.Nam),
        ["u-size-id0-large"] = (BadSectionBounds, SectionKind.Id0),
        ["u-size-id0-small"] = (BadSectionBounds, SectionKind.Id0),
        ["u-size-id2-past-end"] = (Truncated, SectionKind.Id2),
        ["u-stream-offset"] = (BadHeaderField, null),
        ["u-trunc-crc"] = (BadSectionBounds, SectionKind.Id2),
        ["u-trunc-header"] = (Truncated, null),
        ["u-trunc-id0"] = (Truncated, SectionKind.Id0),
        ["u-trunc-id1"] = (Truncated, SectionKind.Id1),
        ["u-trunc-id2"] = (Truncated, SectionKind.Id2),
        ["u-trunc-nam"] = (Truncated, SectionKind.Nam),
        ["u-trunc-til"] = (Truncated, SectionKind.Til),
        ["v6-bad-crc-id0"] = (ChecksumMismatch, SectionKind.Id0),
        ["v6-bad-crc-til"] = (ChecksumMismatch, SectionKind.Til),
        ["v6-bad-id0-magic"] = (BadMagic, SectionKind.Id0),
        ["v6-bad-magic"] = (BadMagic, null),
        ["v6c-bad-id0-magic"] = (BadMagic, SectionKind.Id0),
        ["v6c-bad-til-magic"] = (BadMagic, SectionKind.Til),
        ["v6-id0-child-outside"] = (BadRecord, SectionKind.Id0),
        ["v6-id0-entry-count"] = (BadPage, SectionKind.Id0),
        ["v6-id0-free-pointer"] = (BadHeaderField, SectionKind.Id0),
        ["v6-id0-header-zeroed"] = (BadMagic, SectionKind.Id0),
        ["v6-id0-indent-past-key"] = (BadRecord, SectionKind.Id0),
        ["v6-id0-leaf-type"] = (BadPage, SectionKind.Id0),
        ["v6-id0-page-zeroed"] = (RecordsLost, SectionKind.Id0),
        ["v6-id0-record-past-page"] = (BadRecord, SectionKind.Id0),
        ["v6-id0-root-outside"] = (BadHeaderField, SectionKind.Id0),
        ["v6-id0-root-zeroed"] = (RecordsLost, SectionKind.Id0),
        ["v6-id2-entry-garbage"] = (Truncated, SectionKind.Id2),
        ["v6-id2-no-terminator"] = (Truncated, SectionKind.Id2),
        ["v6-id2-range-count"] = (BadHeaderField, SectionKind.Id2),
        ["v6-id2-range-garbage"] = (BadEntry, SectionKind.Id2),
        ["v6-len-id0-large"] = (BadSectionBounds, SectionKind.Id0),
        ["v6-len-id0-small"] = (BadSectionBounds, SectionKind.Id0),
        ["v6-nam-count"] = (BadHeaderField, SectionKind.Nam),
        ["v6-nam-magic"] = (BadMagic, SectionKind.Nam),
        ["v6-nam-page-count"] = (ChecksumMismatch, SectionKind.Nam),
        ["v6-nam-unsorted"] = (Inconsistent, SectionKind.Nam),
        ["v6-off-overlap"] = (BadSectionBounds, SectionKind.Id1),
        ["v6-off-til-past-end"] = (BadSectionBounds, SectionKind.Til),
        ["v6-til-format"] = (BadHeaderField, SectionKind.Til),
        ["v6-til-macro-bucket"] = (BadEntry, SectionKind.Til),
        ["v6-til-type-count"] = (BadEntry, SectionKind.Til),
        ["v6-til-type-length"] = (BadEntry, SectionKind.Til),
        ["v6-til-type-string"] = (ChecksumMismatch, SectionKind.Til),
        ["v6-trunc-header"] = (Truncated, null),
        ["v6-trunc-id0"] = (BadSectionBounds, SectionKind.Id1),
        ["v6-trunc-id2"] = (Truncated, SectionKind.Id2),
        ["v6-trunc-til"] = (BadSectionBounds, SectionKind.Id2),
        ["v6z-flip-id0"] = (DecompressionFailed, SectionKind.Id0),
        ["v6z-flip-til"] = (DecompressionFailed, SectionKind.Til),
        ["v6z-len-id1-small"] = (Truncated, SectionKind.Id1),
        ["v6z-size-id1"] = (BadSectionBounds, SectionKind.Id1),
        ["v6z-trunc-id1"] = (BadSectionBounds, SectionKind.Nam),
        ["z-flip-end"] = (DecompressionFailed, null),
        ["z-flip-mid"] = (Inconsistent, SectionKind.Id1),
        ["z-size-large"] = (DecompressionFailed, null),
        ["z-size-small"] = (DecompressionFailed, null),
        ["z-trunc-half"] = (DecompressionFailed, null),
    };

    // Fixtures that lose data; -1 means the table is unreadable.
    // Truncated or undecodable ID0 and lost headers drop the Root Node and the typed tables.
    // A zeroed leaf page loses its records; a zeroed root page loses the index records on it
    // (salvage rewrites the lost $ segs V value, hence 1550). Cut TIL or later sections lose types.
    private static readonly Dictionary<string, (long Records, long Functions, long Names, long Types)> LossyCounts = new()
    {
        ["uc-id0-indent-past-key"] = (1556, 18, 62, 6),
        ["uc-id0-page-zeroed"] = (1414, 18, 44, 6),
        ["uc-id0-record-past-page"] = (1556, 18, 62, 6),
        ["uc-id0-root-zeroed"] = (1550, 18, 62, 6),
        ["uc-x-func-no-chunk"] = (1556, 17, 62, 6),
        ["u-trunc-header"] = (0, -1, -1, 0),
        ["u-trunc-id0"] = (498, -1, -1, 0),
        ["u-trunc-id1"] = (1557, 18, 62, 0),
        ["u-trunc-nam"] = (1557, 18, 62, 0),
        ["u-trunc-til"] = (1557, 18, 62, 2),
        ["v6-id0-indent-past-key"] = (1556, 18, 62, 6),
        ["v6-id0-page-zeroed"] = (1414, 18, 44, 6),
        ["v6-id0-record-past-page"] = (1556, 18, 62, 6),
        ["v6-id0-root-zeroed"] = (1550, 18, 62, 6),
        ["v6-trunc-header"] = (0, -1, -1, 0),
        ["v6-trunc-id0"] = (498, -1, -1, 0),
        ["v6-trunc-til"] = (1557, 18, 62, 2),
        ["v6z-flip-id0"] = (0, -1, -1, -1),
        ["v6z-flip-til"] = (1557, 18, 62, 0),
        ["v6z-trunc-id1"] = (1557, 18, 62, 0),
        ["z-flip-end"] = (796, 0, 36, 0),
        ["z-trunc-half"] = (0, -1, -1, 0),
    };

    [Test]
    [MethodDataSource(nameof(Fixtures))]
    public async Task OpenReportsFaultAndCounts(CorruptFixture fixture)
    {
        string path = Path.Combine(Path.GetTempPath(), $"idbparser-salvage-test-{Guid.NewGuid():N}.i64");
        File.WriteAllBytes(path, fixture.Create());
        try
        {
            using var result = IdbSalvage.Open(path);
            var report = result.Report;
            if (ExpectedFaults[fixture.Name] is { } fault)
                await Assert.That(report.HasFault(fault.Kind, fault.Section)).IsTrue();
            else
                await Assert.That(report.IsClean).IsTrue();

            long GetCount(string table) => report.TableCounts.TryGetValue(table, out long count) ? count : -1;
            var counts = (report.Id0RecordsRecovered, GetCount("functions"), GetCount("names"), GetCount("local types"));
            var expected = LossyCounts.TryGetValue(fixture.Name, out var lossy) ? lossy : BaseCounts;
            await Assert.That(counts).IsEqualTo(expected);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Test]
    [MethodDataSource(nameof(Bases))]
    public async Task BaseIsClean(string name)
    {
        using var result = IdbSalvage.Open(CorruptFixtures.GetBasePath(name));
        await Assert.That(result.Report.IsClean).IsTrue();
        await Assert.That(result.Report.Id0RecordsRecovered).IsEqualTo(BaseCounts.Records);
    }

    [Test]
    [Arguments("u-trunc-crc")]
    [Arguments("uc-id0-leaf-type")]
    public async Task RepairedOutputIsClean(string name)
    {
        string folder = Path.Combine(Path.GetTempPath(), $"idbparser-repair-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(folder);
        try
        {
            string input = Path.Combine(folder, "in.i64");
            string output = Path.Combine(folder, "out.i64");
            File.WriteAllBytes(input, CorruptFixtures.Get(name).Create());
            var report = IdbSalvage.Repair(input, output);
            await Assert.That(report.IsClean).IsFalse();

            using (var reopened = IdbSalvage.Open(output))
                await Assert.That(reopened.Report.IsClean).IsTrue();
            using var idb = IdbFile.Open(output);
            await Assert.That(idb.Netnodes.TryGetNodeId("$ funcs", out _)).IsTrue();
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    [Test]
    public async Task RepairRefusesSameOutput()
    {
        string path = CorruptFixtures.GetBasePath(CorruptFixtures.U);
        await Assert.That(() => IdbSalvage.Repair(path, path)).Throws<Exception>();
    }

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
