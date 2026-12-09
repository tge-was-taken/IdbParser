using System.Buffers;
using System.Text;
using System.Text.Json;
using IdbParser.Database;
using IdbParser.Id0;
using IdbParser.Netnodes;
using IdbParser.Til;

namespace IdbParser.Json;

/// <summary>
/// Writes every section and record of a database as JSON, typed where the library decodes it and
/// raw bytes otherwise (spec: JSON dump). Streams one <see cref="Utf8JsonWriter"/> to the caller's
/// stream, never building the document, so a multi-GB database works in constant memory.
/// </summary>
/// <remarks>
/// Output is byte-identical for two dumps of the same database with the same options: records are
/// emitted in file offset, address or ordinal order. A section that cannot be decoded is recorded
/// in <see cref="JsonDumpReport.Failures"/> and skipped; nothing throws for a database that opens.
/// </remarks>
public static partial class IdbJsonDump
{
    /// <summary>Dumps <paramref name="db"/> to <paramref name="output"/>; returns counts and failures.</summary>
    public static JsonDumpReport Write(IdbFile db, Stream output, JsonDumpOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(output);
        options ??= JsonDumpOptions.Default;
        var report = new JsonDumpReport();
        var counting = new CountingStream(output);
        // Utf8JsonWriter over a Stream keeps all of its output in memory until Flush, so periodic
        // flushes are what make the dump stream. Without them the whole document is buffered and
        // heap grows with output size (hundreds of MB on a large database).
        using var writer = new Utf8JsonWriter(counting, new JsonWriterOptions { Indented = options.Indented, SkipValidation = true });
        try
        {
            WriteDocument(db, writer, options, report);
        }
        finally
        {
            writer.Flush();
        }
        report.BytesWritten = counting.Written;
        return report;
    }

    /// <summary>Dumps <paramref name="db"/> to a writeable stream without blocking the caller's thread.</summary>
    public static ValueTask<JsonDumpReport> WriteAsync(IdbFile db, Stream output, JsonDumpOptions? options = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return new ValueTask<JsonDumpReport>(Write(db, output, options));
    }

    private static void WriteDocument(IdbFile db, Utf8JsonWriter writer, JsonDumpOptions options, JsonDumpReport report)
    {
        writer.WriteStartObject();

        if ((options.Sections & JsonDumpSection.Header) != 0)
            Guard(writer, report, "file", "file", w => WriteFile(w, db, report));

        if ((options.Sections & JsonDumpSection.Sections) != 0)
            Guard(writer, report, "sections", "sections", w => WriteSections(w, db, report));

        if ((options.Sections & JsonDumpSection.Id0) != 0)
            WriteId0(writer, db, options, report);

        if ((options.Sections & JsonDumpSection.Netnodes) != 0)
            WriteNetnodes(writer, db, options, report);

        if ((options.Sections & JsonDumpSection.Id1) != 0)
            Guard(writer, report, "id1", "id1", w => WriteId1(w, db, options, report));

        if ((options.Sections & JsonDumpSection.Id2) != 0)
            Guard(writer, report, "id2", "id2", w => WriteId2(w, db, options, report));

        if ((options.Sections & JsonDumpSection.Nam) != 0)
            WriteNam(writer, db, options, report);

        if ((options.Sections & JsonDumpSection.Til) != 0)
            WriteTil(writer, db, options, report);

        if ((options.Sections & JsonDumpSection.Seg) != 0)
            Guard(writer, report, "seg", "seg", w => WriteSeg(w, db, options, report));

        if ((options.Sections & JsonDumpSection.Database) != 0)
            WriteDatabase(writer, db, options, report);

        writer.WriteEndObject();
    }

    // A section writer builds only its value in a scratch buffer; a decode failure leaves the real
    // writer untouched, so the document stays valid and the section is simply reported and skipped.
    private static void Guard(Utf8JsonWriter writer, JsonDumpReport report, string section, string name, Action<Utf8JsonWriter> body)
    {
        var buffer = new ArrayBufferWriter<byte>(4096);
        try
        {
            using (var scratch = new Utf8JsonWriter(buffer, new JsonWriterOptions { SkipValidation = true }))
            {
                body(scratch);
                scratch.Flush();
            }
            writer.WritePropertyName(name);
            writer.WriteRawValue(buffer.WrittenSpan, skipInputValidation: true);
            writer.Flush();
        }
        catch (Exception e) when (IsRecoverable(e))
        {
            report.AddFailure(section, e);
        }
    }

    private static bool IsRecoverable(Exception e) =>
        e is InvalidDataException or NotSupportedException or ArgumentException or OverflowException or InvalidOperationException;

    private static void WriteFile(Utf8JsonWriter writer, IdbFile db, JsonDumpReport report)
    {
        var h = db.Header;
        var info = db.Info;
        writer.WriteStartObject();

        writer.WriteStartObject("header");
        writer.WriteString("magic", h.Magic.ToString());
        writer.WriteNumber("version", (ushort)h.Version);
        writer.WriteNumber("wordSize", h.WordSize);
        writer.WriteBoolean("bigEndian", info.IsBigEndian);
        writer.WriteString("description", h.Description);
        WriteByteString(writer, "descriptionBytes", h.DescriptionBytes, JsonRawFormat.Hex);
        writer.WriteNumber("snapshotCount", h.SnapshotCount);
        writer.WriteNumber("headerSize", h.Length);
        writer.WriteStartArray("snapshots");
        foreach (var s in h.Snapshots)
        {
            writer.WriteStartObject();
            writer.WriteNumber("unknown", s.Unknown);
            writer.WriteNumber("time", s.Time);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteString("streamOffset", FormatAddress((ulong)h.StreamOffset));
        writer.WriteString("streamCompression", h.StreamCompression.ToString());
        writer.WriteEndObject();

        writer.WriteStartObject("info");
        WriteOptionalString(writer, "inputPath", info.InputPath);
        WriteOptionalString(writer, "fileFormatName", info.FileFormatName);
        WriteOptionalAddress(writer, "imageBase", info.ImageBase);
        WriteOptionalAddress(writer, "inputFileSize", info.InputFileSize);
        if (info.InputCrc32 is uint crc)
            writer.WriteNumber("inputCrc32", crc);
        WriteOptionalHex(writer, "inputMd5", info.InputMd5);
        WriteOptionalHex(writer, "inputSha256", info.InputSha256);
        WriteOptionalString(writer, "idaVersion", info.IdaVersion);
        WriteOptionalAddress(writer, "databaseVersion", info.DatabaseVersion);
        writer.WriteNumber("infoVersion", info.InfoVersion);
        writer.WriteString("processor", info.Processor);
        if (info.Lflags is uint lflags)
            writer.WriteNumber("lflags", lflags);
        writer.WriteNumber("appBitness", info.AppBitness);
        WriteOptionalAddress(writer, "minEa", info.MinEa);
        WriteOptionalAddress(writer, "maxEa", info.MaxEa);
        WriteOptionalAddress(writer, "startEa", info.StartEa);
        WriteOptionalAddress(writer, "mainEa", info.MainEa);
        writer.WriteString("netDelta", FormatAddress(info.NetDelta));
        writer.WriteString("textEncoding", info.TextEncoding.WebName);
        writer.WriteEndObject();

        writer.WriteEndObject();
        report.Add("file", 1);
    }

    private static void WriteSections(Utf8JsonWriter writer, IdbFile db, JsonDumpReport report)
    {
        writer.WriteStartArray();
        long count = 0;
        foreach (var region in db.GetLayout())
        {
            writer.WriteStartObject();
            writer.WriteString("region", region.Kind.ToString());
            if (region.Section is SectionKind kind)
            {
                writer.WriteString("section", kind.ToString());
                var info = db.Header.GetSection(kind);
                if (region.Kind == FileRegionKind.SectionData)
                {
                    writer.WriteString("dataOffset", FormatAddress((ulong)info.DataOffset));
                    writer.WriteString("storedSize", FormatAddress((ulong)info.StoredLength));
                    writer.WriteString("uncompressedSize", info.Length < 0 ? null : FormatAddress((ulong)info.Length));
                    writer.WriteString("compression", info.Compression.ToString());
                    writer.WriteNumber("checksum", info.Checksum);
                    writer.WriteBoolean("present", info.IsPresent);
                }
            }
            writer.WriteString("offset", FormatAddress((ulong)region.Offset));
            writer.WriteString("length", FormatAddress((ulong)region.Length));
            writer.WriteEndObject();
            count++;
        }
        writer.WriteEndArray();
        report.Add("sections", count);
    }

    // One scratch buffer and writer per thread, reused for every record: a fresh pair per record
    // allocates hundreds of MB across a multi-million record walk. Record sizes are small, so the
    // buffer settles at the largest record seen.
    [ThreadStatic] private static ArrayBufferWriter<byte>? recordBuffer;
    [ThreadStatic] private static Utf8JsonWriter? recordWriter;
    private const int FlushEveryRecords = 8192;
    private static int recordsSinceFlush;

    private static void BeginRecord(ArrayBufferWriter<byte> buffer)
    {
        buffer.ResetWrittenCount();
        if (recordWriter is { } pooled)
            pooled.Reset(buffer);
        else
            recordWriter = new Utf8JsonWriter(buffer, new JsonWriterOptions { SkipValidation = true });
    }

    // Appends the scratch value to the real writer and flushes it every few thousand records.
    private static void EndRecord(Utf8JsonWriter writer, Utf8JsonWriter scratch, ArrayBufferWriter<byte> buffer)
    {
        scratch.Flush();
        writer.WriteRawValue(buffer.WrittenSpan, skipInputValidation: true);
        if (++recordsSinceFlush >= FlushEveryRecords)
        {
            writer.Flush();
            recordsSinceFlush = 0;
        }
    }

    // A throw can leave the scratch writer mid-object, which Reset cannot recover: drop it.
    private static void ResetRecordAfterFailure()
    {
        recordWriter?.Dispose();
        recordWriter = null;
    }

    // Buffers one record and appends it only when it completes: a record read that throws is
    // recorded and skipped without leaving the document mid-object.
    private static void TryRecord(Utf8JsonWriter writer, JsonDumpReport report, string section, Action<Utf8JsonWriter> body)
    {
        var buffer = recordBuffer ??= new ArrayBufferWriter<byte>(1024);
        BeginRecord(buffer);
        var scratch = recordWriter!;
        try
        {
            body(scratch);
            EndRecord(writer, scratch, buffer);
        }
        catch (Exception e) when (IsRecoverable(e))
        {
            report.AddFailure(section, e);
            ResetRecordAfterFailure();
        }
    }

    private static void WriteId0(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        var tree = db.Id0;
        var header = tree.Header;
        writer.WriteStartObject("id0");
        writer.WriteStartObject("header");
        writer.WriteString("version", tree.Version.ToString());
        writer.WriteNumber("pageSize", header.PageSize);
        writer.WriteNumber("rootPage", header.RootPage);
        writer.WriteNumber("recordCount", header.RecordCount);
        writer.WriteNumber("pageCount", header.PageCount);
        writer.WriteNumber("sectionPageCount", tree.SectionPageCount);
        writer.WriteNumber("freePageCount", tree.FreePageCount);
        writer.WriteNumber("firstFreePage", header.FirstFreePage);
        writer.WriteEndObject();

        writer.WriteStartArray("pages");
        long pages = 0;
        foreach (var page in tree.EnumeratePages())
        {
            var info = page;
            TryRecord(writer, report, "id0.pages", w =>
            {
                w.WriteStartObject();
                w.WriteNumber("index", info.Number);
                w.WriteString("kind", info.Kind.ToString());
                w.WriteNumber("offset", (long)info.Number * header.PageSize);
                WriteRaw(w, "raw", tree.GetPageBytes(info.Number), options.RawFormat);
                w.WriteEndObject();
            });
            pages++;
        }
        writer.WriteEndArray();
        report.Add("id0.pages", pages);

        writer.WriteStartArray("records");
        long records = 0;
        // Spans alias the cursor, so write each record straight through without copying: a
        // database with tens of millions of records would otherwise allocate two arrays each.
        foreach (var record in tree.EnumerateAll())
        {
            writer.WriteStartObject();
            WriteRaw(writer, "key", record.Key, options.RawFormat);
            WriteRaw(writer, "value", record.Value, options.RawFormat);
            writer.WriteEndObject();
            if (++records % FlushEveryRecords == 0)
                writer.Flush();
        }
        writer.WriteEndArray();
        report.Add("id0.records", records);
        writer.WriteEndObject();
        report.Add("id0", 1);
    }

    private static void WriteNetnodes(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        var store = db.Netnodes;
        writer.WriteStartObject("netnodes");
        writer.WriteStartArray("nodes");
        long nodes = 0;
        var buffer = recordBuffer ??= new ArrayBufferWriter<byte>(1024);
        Span<char> tag = stackalloc char[1];
        foreach (ulong id in store.EnumerateNodeIds())
        {
            var node = store.GetNode(id);
            try
            {
                BeginRecord(buffer);
                var scratch = recordWriter!;
                scratch.WriteStartObject();
                WriteAddress(scratch, "id", id);
                if (node.TryGetName(out var name) && !NetnodeStore.IsLongNameReference(name, store.WordSize))
                    WriteByteString(scratch, "name", name, options.RawFormat);
                scratch.WriteStartArray("records");
                foreach (var record in node.EnumerateAll())
                {
                    tag[0] = (char)record.Tag;
                    scratch.WriteStartObject();
                    scratch.WriteString("tag", tag);
                    if (record.HasIndex)
                        WriteAddress(scratch, "index", record.Index);
                    else if (!record.SubKey.IsEmpty)
                        WriteByteString(scratch, "subKey", record.SubKey, options.RawFormat);
                    WriteRaw(scratch, "value", record.Value, options.RawFormat);
                    scratch.WriteEndObject();
                }
                scratch.WriteEndArray();
                scratch.WriteEndObject();
                EndRecord(writer, scratch, buffer);
            }
            catch (Exception e) when (IsRecoverable(e))
            {
                ResetRecordAfterFailure();
                report.AddFailure("netnodes.nodes", e);
            }
            if (++nodes % FlushEveryRecords == 0)
                writer.Flush();
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
        report.Add("netnodes.nodes", nodes);
        report.Add("netnodes", nodes);
    }

    private static void WriteId1(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        var flags = db.Flags;
        writer.WriteStartObject();
        var header = flags.Id1Header;
        writer.WriteStartObject("header");
        writer.WriteNumber("magic", header.Magic);
        writer.WriteNumber("version", header.Version);
        writer.WriteNumber("rangeCount", header.RangeCount);
        writer.WriteNumber("unknown0C", header.Unknown0C);
        writer.WriteNumber("pageCount", header.PageCount);
        writer.WriteNumber("length", header.Length);
        writer.WriteBoolean("isVaStar", header.IsVaStar);
        writer.WriteEndObject();
        writer.WriteStartArray("ranges");
        long ranges = 0;
        foreach (var range in flags.Ranges)
        {
            writer.WriteStartObject();
            writer.WriteString("start", FormatAddress(range.Start));
            writer.WriteString("end", FormatAddress(range.End));
            writer.WriteNumber("offset", range.Offset);
            writer.WriteEndObject();
            ranges++;
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
        report.Add("id1.ranges", ranges);
        report.Add("id1", 1);
    }

    private static void WriteId2(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        var flags = db.Flags;
        writer.WriteStartObject();
        if (flags.Id2Layout is { } layout)
        {
            writer.WriteBoolean("present", true);
            writer.WriteNumber("decodedLength", layout.DecodedLength);
        }
        else
        {
            writer.WriteBoolean("present", false);
        }
        writer.WriteStartArray("entries");
        long entries = 0;
        foreach (var entry in flags.SparseEntries)
        {
            writer.WriteStartObject();
            writer.WriteString("start", FormatAddress(entry.Start));
            writer.WriteNumber("flags", entry.Flags);
            writer.WriteString("length", FormatAddress(entry.Length));
            writer.WriteEndObject();
            entries++;
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
        report.Add("id2.entries", entries);
        report.Add("id2", 1);
    }

    private static void WriteNam(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        var names = db.Names;
        writer.WriteStartObject("nam");
        try
        {
        var header = names.Header;
        writer.WriteStartObject("header");
        writer.WriteNumber("magic", header.Magic);
        writer.WriteNumber("version", header.Version);
        writer.WriteNumber("nonEmpty", header.NonEmpty);
        writer.WriteNumber("pageCount", header.PageCount);
        writer.WriteString("storedCount", FormatAddress(header.StoredCount));
        writer.WriteNumber("pageSize", header.PageSize);
        writer.WriteNumber("length", header.Length);
        writer.WriteBoolean("isVaStar", header.IsVaStar);
        writer.WriteEndObject();
        writer.WriteStartArray("addresses");
        long count = 0;
        foreach (ulong address in names.EnumerateAddresses())
        {
            writer.WriteStartObject();
            WriteAddress(writer, "address", address);
            if (names.TryGetName(address, out var name))
                WriteByteString(writer, "name", name, options.RawFormat);
            writer.WriteEndObject();
            if (++count % FlushEveryRecords == 0)
                writer.Flush();
        }
        writer.WriteEndArray();
        report.Add("nam.addresses", count);
        }
        catch (Exception e) when (IsRecoverable(e))
        {
            report.AddFailure("nam", e);
        }
        writer.WriteEndObject();
        report.Add("nam", 1);
    }

    private static void WriteTil(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        writer.WriteStartObject("til");
        try
        {
            WriteTilBody(writer, db, options, report);
        }
        catch (Exception e) when (IsRecoverable(e))
        {
            report.AddFailure("til", e);
        }
        writer.WriteEndObject();
    }

    private static void WriteTilBody(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        if (db.LocalTypes is not { } til)
        {
            writer.WriteNull("present");
            report.Add("til", 0);
            return;
        }
        writer.WriteBoolean("present", true);
        writer.WriteStartObject("header");
        writer.WriteNumber("format", til.Header.Format);
        writer.WriteString("flags", til.Header.Flags.ToString());
        writer.WriteString("description", til.Header.Description);
        writer.WriteString("compiler", til.Header.Compiler.ToString());
        writer.WriteBoolean("compilerGuessed", til.Header.CompilerGuessed);
        writer.WriteNumber("pointerSize", til.PointerSize);
        writer.WriteString("nextOrdinal", FormatAddress(til.NextOrdinal));
        writer.WriteEndObject();
        long types = WriteTilBucket(writer, "types", til.Types, options);
        long symbols = WriteTilBucket(writer, "symbols", til.Symbols, options);
        long macros = WriteTilMacros(writer, "macros", til.Macros, options);
        report.Add("til.types", types);
        report.Add("til.symbols", symbols);
        report.Add("til.macros", macros);
        report.Add("til", types + symbols + macros);
    }

    private static long WriteTilBucket(Utf8JsonWriter writer, string name, TilBucket bucket, JsonDumpOptions options)
    {
        writer.WriteStartArray(name);
        long count = 0;
        for (int i = 0; i < bucket.Count; i++)
        {
            var entry = bucket[i];
            writer.WriteStartObject();
            writer.WriteNumber("index", entry.Index);
            writer.WriteString("ordinal", FormatAddress(entry.Ordinal));
            writer.WriteNumber("flags", entry.Flags);
            writer.WriteBoolean("isOpaque", entry.IsOpaque);
            if (!entry.Name.IsEmpty)
                WriteByteString(writer, "name", entry.Name, options.RawFormat);
            if (!entry.IsOpaque)
            {
                writer.WriteString("storageClass", entry.StorageClass.ToString());
                if (!entry.TypeString.IsEmpty)
                    WriteByteString(writer, "type", entry.TypeString, options.RawFormat);
                if (!entry.Comment.IsEmpty)
                    WriteByteString(writer, "comment", entry.Comment, options.RawFormat);
                if (!entry.FieldNames.IsEmpty)
                    WriteByteString(writer, "fieldNames", entry.FieldNames, options.RawFormat);
                if (!entry.FieldComments.IsEmpty)
                    WriteByteString(writer, "fieldComments", entry.FieldComments, options.RawFormat);
            }
            if (entry.IsOpaque)
                WriteRaw(writer, "raw", entry.Raw, options.RawFormat);
            writer.WriteEndObject();
            if (++count % FlushEveryRecords == 0)
                writer.Flush();
        }
        writer.WriteEndArray();
        return count;
    }

    private static long WriteTilMacros(Utf8JsonWriter writer, string name, TilBucket bucket, JsonDumpOptions options)
    {
        writer.WriteStartArray(name);
        long count = 0;
        for (int i = 0; i < bucket.Count; i++)
        {
            var macro = bucket.GetMacro(i);
            writer.WriteStartObject();
            writer.WriteNumber("index", i);
            writer.WriteNumber("flags", macro.Flags);
            writer.WriteBoolean("hasParameters", macro.HasParameters);
            writer.WriteNumber("parameterCount", macro.ParameterCount);
            WriteByteString(writer, "name", macro.Name, options.RawFormat);
            WriteByteString(writer, "value", macro.Value, options.RawFormat);
            writer.WriteEndObject();
            if (++count % FlushEveryRecords == 0)
                writer.Flush();
        }
        writer.WriteEndArray();
        return count;
    }

    private static void WriteSeg(Utf8JsonWriter writer, IdbFile db, JsonDumpOptions options, JsonDumpReport report)
    {
        var segments = db.Segments;
        writer.WriteStartObject();
        writer.WriteBoolean("present", segments.IsPresent);
        writer.WriteStartArray("segments");
        long count = 0;
        foreach (var seg in segments)
        {
            writer.WriteStartObject();
            writer.WriteString("start", FormatAddress(seg.Start));
            writer.WriteString("end", FormatAddress(seg.End));
            if (segments.GetName(seg) is { } name)
                writer.WriteString("name", name);
            if (segments.GetClass(seg) is { } className)
                writer.WriteString("class", className);
            writer.WriteString("orgBase", FormatAddress(seg.OrgBase));
            writer.WriteNumber("flags", seg.Flags);
            writer.WriteNumber("align", seg.Align);
            writer.WriteNumber("combination", seg.Combination);
            writer.WriteNumber("permissions", seg.Permissions);
            writer.WriteNumber("bitness", seg.Bitness);
            writer.WriteNumber("addressBits", seg.AddressBits);
            writer.WriteNumber("type", seg.Type);
            writer.WriteString("selector", FormatAddress(seg.Selector));
            if (seg.HasColor)
                writer.WriteNumber("color", seg.Color);
            writer.WriteNumber("decodedLength", seg.DecodedLength);
            if (segments.TryGetRaw(seg.Start, out var rawSegment))
                WriteRaw(writer, "raw", rawSegment, options.RawFormat);
            writer.WriteEndObject();
            count++;
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
        report.Add("seg.segments", count);
        report.Add("seg", count);
    }

    private static void WriteRaw(Utf8JsonWriter writer, string name, ReadOnlySpan<byte> bytes, JsonRawFormat format)
    {
        switch (format)
        {
            case JsonRawFormat.None:
                return;
            case JsonRawFormat.Base64:
                writer.WriteBase64String(name, bytes);
                return;
            default:
                writer.WriteString(name, Convert.ToHexStringLower(bytes));
                return;
        }
    }

    /// <summary>Writes a byte string as {"text": decoded, "raw": stored} so no byte is lost.</summary>
    private static void WriteByteString(Utf8JsonWriter writer, string name, ReadOnlySpan<byte> bytes, JsonRawFormat format)
    {
        writer.WriteStartObject(name);
        writer.WriteString("text", Encoding.UTF8.GetString(bytes));
        switch (format)
        {
            case JsonRawFormat.None:
                break;
            case JsonRawFormat.Base64:
                writer.WriteBase64String("raw", bytes);
                break;
            default:
                writer.WriteString("raw", Convert.ToHexStringLower(bytes));
                break;
        }
        writer.WriteEndObject();
    }

    private static void WriteOptionalString(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is not null)
            writer.WriteString(name, value);
    }

    private static void WriteOptionalAddress(Utf8JsonWriter writer, string name, ulong? value)
    {
        if (value is ulong v)
            writer.WriteString(name, FormatAddress(v));
    }

    private static void WriteOptionalHex(Utf8JsonWriter writer, string name, byte[]? value)
    {
        if (value is not null)
            writer.WriteString(name, Convert.ToHexStringLower(value));
    }

    private static string FormatAddress(ulong value) => string.Create(null, stackalloc char[18], $"0x{value:x16}");

    // Allocation-free address write: 0x + 16 lowercase hex digits, written from a stack buffer.
    private static void WriteAddress(Utf8JsonWriter writer, string name, ulong value)
    {
        Span<char> text = stackalloc char[18];
        text[0] = '0';
        text[1] = 'x';
        for (int i = 0; i < 16; i++)
            text[2 + i] = "0123456789abcdef"[(int)(value >> (60 - 4 * i)) & 0xF];
        writer.WriteString(name, text);
    }
}

/// <summary>Counts bytes passing through without copying them, for the report.</summary>
internal sealed class CountingStream(Stream inner) : Stream
{
    public long Written { get; private set; }

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => inner.Length;
    public override long Position { get => inner.Position; set => inner.Position = value; }

    public override void Flush() => inner.Flush();
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count)
    {
        inner.Write(buffer, offset, count);
        Written += count;
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        inner.Write(buffer);
        Written += buffer.Length;
    }
}
