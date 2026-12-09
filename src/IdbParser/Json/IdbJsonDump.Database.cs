using System.Text.Json;
using IdbParser.Database;

namespace IdbParser.Json;

public static partial class IdbJsonDump
{
    private static void WriteDatabase(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        writer.WriteStartObject("database");
        WriteFunctions(writer, db, options, report);
        WriteNames(writer, db, options, report);
        WriteComments(writer, db, options, report);
        WriteFlagItems(writer, db, options, report);
        WriteEntryPoints(writer, db, options, report);
        WriteImports(writer, db, options, report);
        writer.WriteEndObject();
    }

    // Each table streams row by row; a row that cannot be read is recorded and skipped, and an
    // enumerator that throws part way still leaves a closed array.
    private static void WriteFunctions(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        writer.WriteStartArray("functions");
        long count = 0;
        try
        {
            var table = db.Functions;
            foreach (var chunk in table.EnumerateChunks())
            {
                var c = chunk;
                byte[]? raw = table.TryGetRaw(c.Start, out var span) ? span.ToArray() : null;
                TryRecord(writer, report, "database.functions", w =>
                {
                    w.WriteStartObject();
                    w.WriteString("start", FormatAddress(c.Start));
                    w.WriteString("end", FormatAddress(c.End));
                    w.WriteString("flags", c.Flags.ToString());
                    w.WriteNumber("flagsValue", (ulong)c.Flags);
                    w.WriteString("owner", FormatAddress(c.Owner));
                    w.WriteString("frameNode", FormatAddress(c.FrameNode));
                    w.WriteString("frameSize", FormatAddress(c.FrameSize));
                    w.WriteNumber("savedRegsSize", c.SavedRegsSize);
                    w.WriteString("argsSize", FormatAddress(c.ArgsSize));
                    w.WriteNumber("tailCount", c.TailCount);
                    w.WriteNumber("color", c.Color);
                    w.WriteBoolean("isTail", c.IsTail);
                    w.WriteBoolean("hasFrameFields", c.HasFrameFields);
                    w.WriteNumber("decodedLength", c.DecodedLength);
                    if (raw is not null)
                        WriteRaw(w, "raw", raw, options.RawFormat);
                    w.WriteEndObject();
                });
                count++;
            }
        }
        catch (Exception e) when (IsRecoverable(e))
        {
            report.AddFailure("database.functions", e);
        }
        writer.WriteEndArray();
        report.Add("database.functions", count);
    }

    private static void WriteNames(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        writer.WriteStartArray("names");
        long count = 0;
        try
        {
            foreach (var named in db.Names)
            {
                ulong address = named.Address;
                byte[] name = named.Name.ToArray();
                TryRecord(writer, report, "database.names", w =>
                {
                    w.WriteStartObject();
                    w.WriteString("address", FormatAddress(address));
                    WriteByteString(w, "name", name, options.RawFormat);
                    w.WriteEndObject();
                });
                count++;
            }
        }
        catch (Exception e) when (IsRecoverable(e))
        {
            report.AddFailure("database.names", e);
        }
        writer.WriteEndArray();
        report.Add("database.names", count);
    }

    private static void WriteComments(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        writer.WriteStartArray("comments");
        long count = 0;
        try
        {
            foreach (var record in db.Comments)
            {
                ulong address = record.Address;
                var kind = record.Kind;
                int line = record.Line;
                byte[] text = record.Text.ToArray();
                TryRecord(writer, report, "database.comments", w =>
                {
                    w.WriteStartObject();
                    w.WriteString("address", FormatAddress(address));
                    w.WriteString("kind", kind.ToString());
                    w.WriteNumber("line", line);
                    WriteByteString(w, "text", text, options.RawFormat);
                    w.WriteEndObject();
                });
                count++;
            }
        }
        catch (Exception e) when (IsRecoverable(e))
        {
            report.AddFailure("database.comments", e);
        }
        writer.WriteEndArray();
        report.Add("database.comments", count);
    }

    private static void WriteFlagItems(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        writer.WriteStartArray("flags");
        long count = 0;
        try
        {
            foreach (var item in db.Flags.EnumerateItems())
            {
                var it = item;
                TryRecord(writer, report, "database.flags", w =>
                {
                    w.WriteStartObject();
                    w.WriteString("start", FormatAddress(it.Start));
                    w.WriteString("end", FormatAddress(it.End));
                    w.WriteString("next", FormatAddress(it.Next));
                    w.WriteNumber("flags", it.Flags);
                    w.WriteBoolean("isTail", it.IsTail);
                    w.WriteEndObject();
                });
                count++;
            }
        }
        catch (Exception e) when (IsRecoverable(e))
        {
            report.AddFailure("database.flags", e);
        }
        writer.WriteEndArray();
        report.Add("database.flags", count);
    }

    private static void WriteEntryPoints(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        writer.WriteStartArray("entries");
        long count = 0;
        try
        {
            foreach (var entry in db.EntryPoints)
            {
                ulong ordinal = entry.Ordinal;
                ulong address = entry.Address;
                byte[] name = entry.Name.ToArray();
                byte[] forwarder = entry.Forwarder.ToArray();
                TryRecord(writer, report, "database.entries", w =>
                {
                    w.WriteStartObject();
                    w.WriteString("ordinal", FormatAddress(ordinal));
                    w.WriteString("address", FormatAddress(address));
                    WriteByteString(w, "name", name, options.RawFormat);
                    WriteByteString(w, "forwarder", forwarder, options.RawFormat);
                    w.WriteEndObject();
                });
                count++;
            }
        }
        catch (Exception e) when (IsRecoverable(e))
        {
            report.AddFailure("database.entries", e);
        }
        writer.WriteEndArray();
        report.Add("database.entries", count);
    }

    private static void WriteImports(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        writer.WriteStartArray("imports");
        long modules = 0;
        long items = 0;
        try
        {
            foreach (var module in db.Imports)
            {
                var m = module;
                byte[] name = m.Name.ToArray();
                writer.WriteStartObject();
                writer.WriteNumber("index", m.Index);
                WriteByteString(writer, "name", name, options.RawFormat);
                writer.WriteString("node", FormatAddress(m.Node));
                writer.WriteStartArray("items");
                try
                {
                    foreach (var item in db.Imports.EnumerateItems(m.Node))
                    {
                        ulong itemAddress = item.Address;
                        ulong itemOrdinal = item.Ordinal;
                        byte[] itemName = item.Name.ToArray();
                        TryRecord(writer, report, "database.imports", w =>
                        {
                            w.WriteStartObject();
                            w.WriteString("address", FormatAddress(itemAddress));
                            w.WriteString("ordinal", FormatAddress(itemOrdinal));
                            WriteByteString(w, "name", itemName, options.RawFormat);
                            w.WriteEndObject();
                        });
                        items++;
                    }
                }
                catch (Exception e) when (IsRecoverable(e))
                {
                    report.AddFailure("database.imports", e);
                }
                writer.WriteEndArray();
                writer.WriteEndObject();
                modules++;
            }
        }
        catch (Exception e) when (IsRecoverable(e))
        {
            report.AddFailure("database.imports", e);
        }
        writer.WriteEndArray();
        report.Add("database.imports", modules);
        report.Add("database.importItems", items);
    }
}
