using IdbParser.Database;

namespace IdbParser.Tests;

/// <summary>Function edits on np_u (addresses from the IDA ground truth run e1): reads see them before and after save.</summary>
public class FunctionEditTests
{
    [Test]
    public async Task FunctionEditsSurviveSave()
    {
        string output = Path.Combine(Path.GetTempPath(), $"fedit-{Guid.NewGuid():N}.i64");
        try
        {
            await EditAndCheck(output);
        }
        finally
        {
            File.Delete(output);
        }
    }

    private static async Task EditAndCheck(string output)
    {
        using (var idb = IdbFile.Open(Samples.Get("np_u.exe.i64")))
        {
            var functions = idb.Functions;
            functions.DeleteFunction(0x1400012DC);
            functions.RemoveTail(0x140001B28, 0x140027550);
            functions.AppendTail(0x1400013A0, 0x140027550, 0x140027568);
            functions.AppendTail(0x1400014E0, 0x140027550, 0x140027568);
            functions.DeleteFunction(0x140001380);
            functions.CreateFunction(0x140001380, 0x14000138C);
            functions.SetEnd(0x140001440, 0x140001463);
            IdbWriter.Write(idb, output);
        }
        using var edited = IdbFile.Open(output);
        var f = edited.Functions;
        await Assert.That(f.TryGetFunction(0x1400012DC, out _)).IsFalse();
        await Assert.That(edited.Flags.GetFlags(0x1400012DC) & ByteFlags.FunctionStart).IsEqualTo(0u);
        await Assert.That(f.TryGetFunction(0x140001380, out var created)).IsTrue();
        await Assert.That(created.End).IsEqualTo(0x14000138CUL);
        await Assert.That(created.Flags).IsEqualTo(FunctionTable.DefaultFlags);
        await Assert.That(f.TryGetFunction(0x140001440, out var shrunk)).IsTrue();
        await Assert.That(shrunk.End).IsEqualTo(0x140001463UL);
        var referers = f.GetReferers(f.GetTails(0x1400014E0)[0]);
        await Assert.That(referers.Length).IsEqualTo(2);
        await Assert.That(referers[0]).IsEqualTo(0x1400013A0UL);
        await Assert.That(referers[1]).IsEqualTo(0x1400014E0UL);
        await Assert.That(f.GetTails(0x140001B28).Count).IsEqualTo(0);
    }

    [Test]
    public async Task OverlapsAreRefused()
    {
        using var idb = IdbFile.Open(Samples.Get("np_u.exe.i64"));
        var functions = idb.Functions;
        await Assert.That(() => functions.CreateFunction(0x140001380, 0x14000138C)).Throws<InvalidOperationException>();
        await Assert.That(() => functions.SetEnd(0x140001440, 0x140001490)).Throws<InvalidOperationException>();
        await Assert.That(() => functions.AppendTail(0x1400013A0, 0x140027550, 0x140027560)).Throws<InvalidOperationException>();
        await Assert.That(idb.HasEdits(SectionKind.Id0)).IsFalse();
    }

    /// <summary>
    /// A shrink over stack variables and a shrink on a pre-9.0 frame are refused (IDA drops the
    /// frame members and rewrites those frames, which this library cannot reproduce); the same
    /// function still shrinks at a boundary without stack variables.
    /// </summary>
    [Test]
    public async Task FrameTouchingEditsAreRefused()
    {
        using (var idb = IdbFile.Open(Samples.Get("np_u.exe.i64")))
        {
            var functions = idb.Functions;
            // 0x140001094 has a frame with locals and a stack variable in 0x14000109B-0x1400011B3.
            string reason = Refused(() => functions.SetEnd(0x140001094, 0x14000109B));
            await Assert.That(reason).Contains("stack variables");
            await Assert.That(idb.HasEdits(SectionKind.Id0)).IsFalse();
            functions.SetEnd(0x140001094, 0x1400011B3);
            await Assert.That(functions.TryGetFunction(0x140001094, out var shrunk)).IsTrue();
            await Assert.That(shrunk.End).IsEqualTo(0x1400011B3UL);
        }
        using (var idb = IdbFile.Open(Samples.Get("kernel32-v6.5.i64")))
        {
            var functions = idb.Functions;
            string reason = Refused(() => functions.RemoveTail(0x689017D4, 0x689018E5));
            await Assert.That(reason).Contains("pre-9.0");
            reason = Refused(() => functions.SetEnd(0x68901010, 0x68901013));
            await Assert.That(reason).Contains("pre-9.0");
            await Assert.That(idb.HasEdits(SectionKind.Id0)).IsFalse();
        }
    }

    private static string Refused(Action edit)
    {
        try
        {
            edit();
        }
        catch (InvalidOperationException error)
        {
            return error.Message;
        }
        Assert.Fail("the edit was applied, not refused");
        return "";
    }
}
