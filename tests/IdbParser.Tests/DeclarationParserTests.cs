using System.Text;
using IdbParser.Til;

namespace IdbParser.Tests;

public class DeclarationParserTests
{
    public static IEnumerable<string> AllSamples() => Samples.All();

    public static IEnumerable<string> StockTils() => Samples.GetStockTils();

    private static readonly RegisterNames X86 = new(RegisterSet.X86, 4);

    private static string Reprint(string text, TilFile? til = null, RegisterNames? registers = null)
    {
        var parsed = new DeclarationParser(til, registers).ParseDeclaration(text);
        return Print(til, registers, parsed);
    }

    private static string Print(TilFile? til, RegisterNames? registers, ParsedDeclaration parsed) =>
        new TypePrinter(til ?? GetPrinterTil()) { Registers = registers }.PrintDeclaration(parsed.Name, parsed.Type);

    private static TilFile? printerTil;

    // Resolved on first use, not in a static initializer: a missing sample must skip the test,
    // and a skip thrown from a type initializer fails it instead.
    private static TilFile GetPrinterTil()
    {
        string path = Samples.Get("3dpinball-ps2.elf.til");
        return LazyInitializer.EnsureInitialized(ref printerTil, () => TilFile.Open(path));
    }

    [Test]
    [Arguments("struct {int a;char *b;} foo;")]
    [Arguments("union {unsigned __int8 x;float f;double d[4];} u;")]
    [Arguments("enum : unsigned __int8 {A = 0x0,B = 0x5,C = 0x6,} e;")]
    [Arguments("enum __bitmask {F1 = 0x1,F2 = 0x2,} flags;")]
    [Arguments("int (__cdecl *callback)(void *ctx, const char *name);")]
    [Arguments("int (*printf_t)(const char *format, ...);")]
    [Arguments("void __stdcall f(int a[4], struct _GUID *g);")]
    [Arguments("struct __attribute__((packed)) {_BYTE b;_DWORD d : 3;__declspec(align(8)) __int64 q;} p;")]
    [Arguments("int (*table[3])[5];")]
    [Arguments("static void __cdecl __noreturn die();")]
    [Arguments("char *const *__restrict argv;")]
    public async Task ReprintsDeclarations(string text)
    {
        await Assert.That(Reprint(text)).IsEqualTo(text.Replace("_DWORD d : 3", "__int32 d : 3"));
    }

    [Test]
    public async Task ParsesUsercallLocations()
    {
        const string text = "int __usercall f@<eax>(int a@<ecx>, __int64 b@<edx:eax>, int c@<^8.4>);";
        await Assert.That(Reprint(text, null, X86)).IsEqualTo("int __usercall f@<eax>(int a@<ecx>, __int64 b@<edx:eax>, int c@<^8.4>);");
    }

    [Test]
    public async Task ParsesHeaderStyleDeclarations()
    {
        const string text = """
            #include <stdint.h>
            #pragma pack(push, 1)
            /* a comment */
            typedef struct _FOO {
                int a; // trailing
                struct _FOO *next;
                enum COLOR { RED, GREEN = 4, BLUE } color;
                unsigned flags : 4, more : 2;
            } FOO, *PFOO;
            #pragma pack(pop)
            """;
        var parsed = new DeclarationParser().Parse(text);
        await Assert.That(string.Join("|", parsed.Select(p => p.Name))).IsEqualTo("COLOR|_FOO|FOO|PFOO");
        var foo = (UdtType)parsed[1].Type;
        await Assert.That(foo.Pack).IsEqualTo(1);
        await Assert.That(foo.Members.Length).IsEqualTo(5);
        await Assert.That(((EnumType)parsed[0].Type).Members[2].Value).IsEqualTo(5UL);
        await Assert.That(Print(null, null, parsed[3])).IsEqualTo("struct _FOO *PFOO;");
    }

    [Test]
    [Arguments("struct { int a; } x", 1, 20)]
    [Arguments("int f(int a,\n  float b c);", 2, 11)]
    [Arguments("struct s { unsigned float x; };", 1, 21)]
    public async Task ErrorsCarryLineAndColumn(string text, int line, int column)
    {
        var e = await Assert.That(() => new DeclarationParser().Parse(text)).Throws<DeclarationParseException>();
        await Assert.That((e!.Line, e.Column)).IsEqualTo((line, column));
    }

    [Test]
    [MethodDataSource(nameof(AllSamples))]
    public async Task DatabaseTypesRoundTrip(string name)
    {
        using var idb = IdbFile.Open(Samples.Get(name));
        if (idb.LocalTypes is not TilFile til)
            return;
        await Assert.That(CheckRoundTrip(til, idb.Registers)).IsNull();
    }

    [Test]
    [MethodDataSource(nameof(StockTils))]
    public async Task StockTypesRoundTrip(string relativePath)
    {
        string path = Path.Combine(Samples.IdaTilFolder, relativePath);
        if (!File.Exists(path))
            Skip.Test($"{path} not found");
        using var til = TilFile.Open(path);
        var registers = relativePath.StartsWith("pc", StringComparison.Ordinal) ? new RegisterNames(RegisterSet.X86, til.Header.PointerSize)
            : relativePath.StartsWith("arm", StringComparison.Ordinal) ? new RegisterNames(RegisterSet.Arm, til.Header.PointerSize)
            : new RegisterNames(RegisterSet.Unknown, til.Header.PointerSize);
        await Assert.That(CheckRoundTrip(til, registers)).IsNull();
    }

    // Every type prints the same after a parse of its printed declaration; null when all do.
    internal static string? CheckRoundTrip(TilFile til, RegisterNames registers)
    {
        var printer = new TypePrinter(til) { Registers = registers };
        var parser = new DeclarationParser(til, registers);
        var failures = new StringBuilder();
        int failed = 0, count = til.Types.Count;
        for (int i = 0; i < count; i++)
        {
            string name = Encoding.UTF8.GetString(til.Types.GetName(i));
            if (name.Length == 0)
                continue;
            string printed;
            try
            {
                printed = printer.PrintDeclaration(name, til.GetType(i));
            }
            catch (InvalidDataException)
            {
                continue;
            }
            string result;
            try
            {
                var parsed = parser.ParseDeclaration(printed);
                result = printer.PrintDeclaration(parsed.Name, parsed.Type);
            }
            catch (FormatException e)
            {
                result = "error " + e.Message;
            }
            // A reference with an empty name prints no type.
            if (result == printed || printed.StartsWith(' '))
                continue;
            if (failed++ < 20)
                failures.Append('\n').Append(printed).Append("\n  -> ").Append(result);
        }
        return failed == 0 ? null : $"{failed} of {count} differ:{failures}";
    }
}
