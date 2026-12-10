using System.Globalization;

namespace IdbParser.Til;

/// <summary>A named type from <see cref="DeclarationParser"/>.</summary>
public sealed record ParsedDeclaration(string Name, TilType Type);

public sealed class DeclarationParseException(string message, int line, int column)
    : FormatException($"{line}:{column}: {message}")
{
    public int Line { get; } = line;
    public int Column { get; } = column;
}

/// <summary>
/// Parses C declarations, as <see cref="TypePrinter.PrintDeclaration"/> writes them and as found in
/// headers, into named types. "typedef" is optional: "int x;" declares a type x of int. A struct,
/// union or enum with a tag and a body declares the tag too.
/// </summary>
public sealed class DeclarationParser
{
    private readonly TilFile? til;
    private readonly RegisterNames? registers;
    private List<Token> tokens = [];
    private int pos;
    private List<ParsedDeclaration> output = [];
    private int pack;
    private readonly Stack<int> packStack = new();

    /// <param name="til">Types that names refer to (array typedefs, bitfield sizes, default sizes); may be null.</param>
    /// <param name="registers">Register names for "@&lt;...&gt;" argument locations; null refuses them.</param>
    public DeclarationParser(TilFile? til = null, RegisterNames? registers = null)
    {
        this.til = til;
        this.registers = registers;
    }

    /// <summary>All types the text declares, nested tag definitions before the types that use them.</summary>
    public List<ParsedDeclaration> Parse(string text)
    {
        tokens = DeclarationLexer.Tokenize(text);
        pos = 0;
        output = [];
        pack = 0;
        packStack.Clear();
        while (Peek.Kind != TokenKind.End)
        {
            if (Peek.Kind == TokenKind.Pragma)
                ParsePragma(Next());
            else if (Accept(";"))
                continue;
            else
                ParseTopDeclaration();
        }
        return output;
    }

    /// <summary>The one type the text declares last (a definition's nested tags are dropped).</summary>
    public ParsedDeclaration ParseDeclaration(string text)
    {
        var all = Parse(text);
        return all.Count > 0 ? all[^1] : throw new DeclarationParseException("no declaration", 1, 1);
    }

    private Token Peek => tokens[pos];

    private Token PeekAhead(int offset) => tokens[Math.Min(pos + offset, tokens.Count - 1)];

    private Token Next() => tokens[pos++];

    private bool Accept(string text)
    {
        if (!Peek.Is(text))
            return false;
        pos++;
        return true;
    }

    private Token Expect(string text) =>
        Peek.Is(text) ? Next() : throw Error($"expected '{text}', found {Describe(Peek)}");

    private DeclarationParseException Error(string message) => Error(message, Peek);

    private static DeclarationParseException Error(string message, Token at) => new(message, at.Line, at.Column);

    private static string Describe(Token token) => token.Kind == TokenKind.End ? "end of input" : $"'{token.Text}'";

    private void ParsePragma(Token token)
    {
        string args = token.Text.Trim().TrimStart('(').TrimEnd(')');
        var parts = args.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            pack = 0;
            return;
        }
        if (parts[0] == "push")
        {
            packStack.Push(pack);
            if (parts.Length > 1 && int.TryParse(parts[^1], CultureInfo.InvariantCulture, out int pushed))
                pack = pushed;
            return;
        }
        if (parts[0] == "pop")
        {
            pack = packStack.Count > 0 ? packStack.Pop() : 0;
            return;
        }
        if (int.TryParse(parts[0], CultureInfo.InvariantCulture, out int value))
            pack = value;
    }

    // ---- top level

    private void ParseTopDeclaration()
    {
        var spec = ParseSpecifiers();
        if (Accept(";"))
            return;
        bool first = true;
        while (true)
        {
            var start = Peek;
            var declarator = ParseDeclarator(DeclaratorContext.Top);
            if (declarator.Name is null)
                throw Error("declaration has no name", start);
            var type = spec.ApplyHead(declarator.Apply(spec.Type));
            if (spec.IsStatic && type is FunctionType function)
                type = Rebuild(function, null, FunctionAttributes.Static);
            // typedef struct foo {...} foo; names the struct once.
            bool selfTypedef = type is ReferenceType { ReferenceKind: not ReferenceKind.Typedef } r && r.Name == declarator.Name && spec.TagName == r.Name;
            if (!selfTypedef)
                output.Add(new ParsedDeclaration(declarator.Name, type));
            // typedef struct {...} FOO, *PFOO;: later declarators refer to FOO.
            if (first && spec.IsAnonymousBody && ReferenceEquals(type, spec.Type))
                spec = spec with { Type = new ReferenceType(ReferenceKind.Typedef, declarator.Name, 0), IsAnonymousBody = false };
            first = false;
            if (Accept(";"))
                return;
            if (Peek.Is("{"))
                throw Error("function bodies are not supported");
            Expect(",");
        }
    }

    // ---- specifiers

    private sealed record Specifiers(TilType Type)
    {
        public bool IsTypedef { get; init; }
        public bool IsStatic { get; init; }

        /// <summary>Tag of a struct, union or enum the specifiers define with a body.</summary>
        public string? TagName { get; init; }

        public bool IsAnonymousBody { get; init; }
        public int Alignment { get; init; }

        /// <summary>Calling convention and attributes written before the type.</summary>
        public FunctionHead Head { get; init; }

        public TilType ApplyHead(TilType type) =>
            !Head.IsEmpty && type is FunctionType function ? Rebuild(function, Head.Convention, Head.Attributes) : type;
    }

    private static readonly HashSet<string> Ignored =
    [
        "extern", "inline", "__inline", "__forceinline", "register", "auto", "__unaligned", "__export", "__import", "__cdecl_",
    ];

    private Specifiers ParseSpecifiers()
    {
        bool isConst = false, isVolatile = false, isTypedef = false, isStatic = false;
        bool signed = false, unsigned = false;
        int shortCount = 0, longCount = 0, alignment = 0;
        string? baseName = null;
        Token baseToken = Peek;
        Func<bool, bool, TilType>? make = null;
        string? tagName = null;
        bool anonymousBody = false;
        var head = new FunctionHead(null, FunctionAttributes.None);
        var start = Peek;
        while (true)
        {
            var token = Peek;
            if (token.Kind != TokenKind.Identifier)
                break;
            string word = token.Text;
            switch (word)
            {
                case "const":
                    isConst = true;
                    break;
                case "volatile":
                    isVolatile = true;
                    break;
                case "typedef":
                    isTypedef = true;
                    break;
                case "static":
                    isStatic = true;
                    break;
                case "signed":
                    signed = true;
                    break;
                case "unsigned":
                    unsigned = true;
                    break;
                case "short":
                    shortCount++;
                    break;
                case "long":
                    longCount++;
                    break;
                case "__attribute__":
                case "__declspec":
                    pos++;
                    alignment = ParseAttribute(word, out _, alignment);
                    continue;
                case "struct":
                case "union":
                case "enum":
                    if (make is not null || baseName is not null)
                        throw Error($"unexpected '{word}'");
                    pos++;
                    make = ParseTag(word, out tagName, out anonymousBody);
                    continue;
                default:
                    // "typedef char bool;": a keyword after a complete type is the declared name.
                    bool typeSeen = baseName is not null || make is not null;
                    if (typeSeen && IsNameAhead())
                        goto done;
                    if (Ignored.Contains(word))
                        break;
                    // "__noreturn void f();": function attributes before the return type.
                    if (!typeSeen && GetCallingConvention(word) is { } leadingConvention)
                    {
                        head = head with { Convention = leadingConvention };
                        break;
                    }
                    if (!typeSeen && word is "__noreturn" or "__pure")
                    {
                        head = head with { Attributes = head.Attributes | (word == "__pure" ? FunctionAttributes.Pure : FunctionAttributes.NoReturn) };
                        break;
                    }
                    if (IsBuiltinName(word))
                    {
                        if (baseName is not null || make is not null)
                            throw Error($"two types in one declaration: '{baseName}' and '{word}'");
                        baseName = word;
                        baseToken = token;
                        break;
                    }
                    // A name is a type name until a type has been seen.
                    if (baseName is not null || make is not null || signed || unsigned || shortCount > 0 || longCount > 0 || IsDeclaratorKeyword(word))
                        goto done;
                    make = MakeNamedType(TakeName());
                    continue;
            }
            pos++;
        }
        done:
        TilType type;
        if (make is not null)
        {
            if (signed || unsigned || shortCount > 0 || longCount > 0)
                throw Error("signed, unsigned, short or long with a named type", start);
            type = make(isConst, isVolatile);
        }
        else if (baseName is null && !signed && !unsigned && shortCount == 0 && longCount == 0)
        {
            throw Error($"expected a type, found {Describe(Peek)}");
        }
        else
        {
            type = MakeBasic(baseName, signed, unsigned, shortCount, longCount, isConst, isVolatile, baseToken);
        }
        return new Specifiers(type)
        {
            IsTypedef = isTypedef,
            IsStatic = isStatic,
            TagName = tagName,
            IsAnonymousBody = anonymousBody,
            Alignment = alignment,
            Head = head,
        };
    }

    // The token after the current one ends a declarator, so the current one is a name.
    private bool IsNameAhead() => PeekAhead(1) is { Kind: TokenKind.Punct, Text: ";" or "," or ")" or "[" or ":" or "=" } or { Kind: TokenKind.Location };

    // A name, with IDA's suffix for a duplicate name ("aMissionResult:352") when written without spaces.
    private string TakeName()
    {
        var token = Next();
        string name = token.Text;
        while (Peek.Is(":") && IsAdjacent(token, Peek) && PeekAhead(1) is { Kind: TokenKind.Number } number && IsAdjacent(Peek, number))
        {
            name += ":" + number.Text;
            pos += 2;
            token = number;
        }
        return name;
    }

    private static bool IsAdjacent(Token first, Token second) => first.Line == second.Line && first.Column + first.Text.Length == second.Column;

    private Func<bool, bool, TilType> MakeNamedType(string name)
    {
        if (name.StartsWith('#'))
        {
            uint ordinal = uint.Parse(name.AsSpan(1), CultureInfo.InvariantCulture);
            return (c, v) => new ReferenceType(ReferenceKind.Typedef, null, ordinal) { IsConst = c, IsVolatile = v };
        }
        return (c, v) => new ReferenceType(ReferenceKind.Typedef, name, 0) { IsConst = c, IsVolatile = v };
    }

    private static bool IsBuiltinName(string word) => word switch
    {
        "void" or "char" or "int" or "float" or "double" or "bool" or "__int8" or "__int16" or "__int32" or "__int64" or "__int128"
            or "_BYTE" or "_WORD" or "_DWORD" or "_QWORD" or "_OWORD" or "_TBYTE" or "_UNKNOWN" or "_BOOL1" or "_BOOL2" or "_BOOL4" or "_BOOL8"
            or "_SEG" => true,
        _ => false,
    };

    private static bool IsDeclaratorKeyword(string word) => GetCallingConvention(word) is not null || word is "__noreturn" or "__pure" or "__hidden";

    private BasicType MakeBasic(string? name, bool signed, bool unsigned, int shortCount, int longCount, bool c, bool v, Token at)
    {
        var sign = unsigned ? IntegerSign.Unsigned : signed ? IntegerSign.Signed : IntegerSign.Unknown;
        if (signed && unsigned)
            throw Error("both signed and unsigned", at);
        BasicType Integer(int size) => new(TypeKind.Integer, size) { Sign = sign, IsConst = c, IsVolatile = v };
        if (shortCount > 0 || longCount > 0)
        {
            if (name == "double" && longCount == 1 && shortCount == 0 && sign == IntegerSign.Unknown)
                return new BasicType(TypeKind.Float, 0) { IsLongDouble = true, IsConst = c, IsVolatile = v };
            if (name is not (null or "int"))
                throw Error($"short or long with '{name}'", at);
            var header = til?.Header;
            int size = shortCount > 0 ? header?.SizeShort ?? 2 : longCount == 1 ? header?.SizeLong ?? 4 : header?.SizeLongLong ?? 8;
            // IDA stores a long of the int size as int.
            if (longCount == 1 && size == GetIntSize())
                return new BasicType(TypeKind.Integer, 0) { IsInt = true, Sign = sign, IsConst = c, IsVolatile = v };
            return Integer(size);
        }
        switch (name)
        {
            case null:
            case "int":
                return new BasicType(TypeKind.Integer, 0) { IsInt = true, Sign = sign, IsConst = c, IsVolatile = v };
            case "char":
                return sign == IntegerSign.Unknown ? new BasicType(TypeKind.Integer, 1) { IsChar = true, IsConst = c, IsVolatile = v } : Integer(1);
            case "__int8":
                return Integer(1);
            case "__int16":
                return Integer(2);
            case "__int32":
                return Integer(4);
            case "__int64":
                return Integer(8);
            case "__int128":
                return Integer(16);
        }
        if (sign != IntegerSign.Unknown)
            throw Error($"signed or unsigned with '{name}'", at);
        return name switch
        {
            "void" => new BasicType(TypeKind.Void, 0) { IsConst = c, IsVolatile = v },
            "float" => new BasicType(TypeKind.Float, 4) { IsConst = c, IsVolatile = v },
            "double" => new BasicType(TypeKind.Float, 8) { IsConst = c, IsVolatile = v },
            "_TBYTE" => new BasicType(TypeKind.Float, 0) { IsSpecialFloat = true, IsConst = c, IsVolatile = v },
            "bool" => new BasicType(TypeKind.Bool, 0) { IsConst = c, IsVolatile = v },
            "_BOOL1" => new BasicType(TypeKind.Bool, 1) { IsConst = c, IsVolatile = v },
            "_BOOL2" => new BasicType(TypeKind.Bool, 2) { IsConst = c, IsVolatile = v },
            "_BOOL4" => new BasicType(TypeKind.Bool, 4) { IsConst = c, IsVolatile = v },
            "_BOOL8" => new BasicType(TypeKind.Bool, 8) { IsConst = c, IsVolatile = v },
            "_BYTE" => new BasicType(TypeKind.Unknown, 1) { IsConst = c, IsVolatile = v },
            "_WORD" => new BasicType(TypeKind.Unknown, 2) { IsConst = c, IsVolatile = v },
            "_DWORD" => new BasicType(TypeKind.Unknown, 4) { IsConst = c, IsVolatile = v },
            "_QWORD" => new BasicType(TypeKind.Unknown, 8) { IsConst = c, IsVolatile = v },
            "_OWORD" => new BasicType(TypeKind.Unknown, 16) { IsConst = c, IsVolatile = v },
            "_UNKNOWN" => new BasicType(TypeKind.Unknown, 0) { IsConst = c, IsVolatile = v },
            "_SEG" => new BasicType(TypeKind.Integer, 0) { IsInt = true, IsSegmentRegister = true, IsConst = c, IsVolatile = v },
            _ => throw Error($"unknown type '{name}'", at),
        };
    }

    // __attribute__((packed, aligned(n))) or __declspec(align(n)); returns the alignment.
    private int ParseAttribute(string keyword, out bool packed, int alignment)
    {
        packed = false;
        Expect("(");
        bool gnu = keyword == "__attribute__";
        if (gnu)
            Expect("(");
        while (!Peek.Is(")"))
        {
            var name = Next();
            if (name.Kind != TokenKind.Identifier)
                throw Error($"expected an attribute, found {Describe(name)}", name);
            string word = name.Text.Trim('_');
            if (word is "aligned" or "align")
            {
                if (Accept("("))
                {
                    alignment = (int)ParseConstant([]);
                    Expect(")");
                }
                else
                {
                    alignment = 16;
                }
            }
            else if (word == "packed")
            {
                packed = true;
            }
            else if (Accept("("))
            {
                SkipBalanced();
            }
            if (!Accept(","))
                break;
        }
        Expect(")");
        if (gnu)
            Expect(")");
        return alignment;
    }

    // After an opening parenthesis: skips to the matching one.
    private void SkipBalanced()
    {
        int depth = 1;
        while (depth > 0)
        {
            var token = Next();
            if (token.Kind == TokenKind.End)
                throw Error("unbalanced parentheses", token);
            if (token.Is("("))
                depth++;
            else if (token.Is(")"))
                depth--;
        }
    }

    // ---- struct, union, enum

    private Func<bool, bool, TilType> ParseTag(string keyword, out string? tagName, out bool anonymousBody)
    {
        bool isEnum = keyword == "enum";
        uint attributes = 0;
        int alignment = 0;
        var format = EnumFormat.Hex;
        bool bitmask = false;
        tagName = null;
        while (Peek.Kind == TokenKind.Identifier)
        {
            string word = Peek.Text;
            if (word is "__attribute__" or "__declspec")
            {
                pos++;
                alignment = ParseAttribute(word, out bool packed, alignment);
                if (packed)
                    attributes |= UdtType.UdtUnaligned;
                continue;
            }
            if (!isEnum && word == "__cppobj")
                attributes |= UdtType.UdtCppObject;
            else if (isEnum && word == "__bitmask")
                bitmask = true;
            else if (isEnum && word == "__char")
                format = EnumFormat.Char;
            else if (isEnum && word == "__dec")
                format = EnumFormat.SignedDecimal;
            else if (isEnum && word == "__udec")
                format = EnumFormat.UnsignedDecimal;
            else if (isEnum && word == "__hex")
                format = EnumFormat.Hex;
            else if (isEnum && word == "__oct")
                attributes |= EnumType.EnumOctal;
            else if (isEnum && word == "__bin")
                attributes |= EnumType.EnumBinary;
            else if (tagName is null && !IsBuiltinName(word) && word is not ("const" or "volatile"))
            {
                tagName = TakeName();
                continue;
            }
            else
                break;
            pos++;
        }
        var kind = keyword switch { "struct" => ReferenceKind.Struct, "union" => ReferenceKind.Union, _ => ReferenceKind.Enum };
        string? name = tagName;
        anonymousBody = false;
        if (!Peek.Is("{") && !Peek.Is(":"))
        {
            tagName = null;
            if (name is null)
                throw Error($"{keyword} without a name or a body");
            return MakeTagReference(kind, name);
        }
        // "enum E : int;" is a forward declaration with a base type.
        Func<bool, bool, TilType> make;
        if (isEnum)
        {
            int storage = 0;
            if (Accept(":"))
            {
                var baseSpec = ParseSpecifiers();
                if (baseSpec.Type is not BasicType { Kind: TypeKind.Integer } baseType)
                    throw Error("enum base is not an integer type");
                storage = baseType.Size != 0 ? baseType.Size : GetIntSize();
                if (baseType.Sign == IntegerSign.Unsigned)
                    attributes |= EnumType.EnumUnsigned;
                if (!Peek.Is("{"))
                {
                    tagName = null;
                    return name is null ? throw Error("enum without a name or a body") : MakeTagReference(kind, name);
                }
            }
            var members = ParseEnumBody(storage);
            if (storage == 8)
                attributes |= EnumType.Enum64Bit;
            make = (c, v) => new EnumType(members)
            {
                IsBitmask = bitmask,
                StorageSize = storage,
                Format = format,
                Attributes = attributes,
                Tah = new TypeAttributes(attributes),
                IsConst = c,
                IsVolatile = v,
            };
        }
        else
        {
            var bases = new List<UdtMember>();
            if (Accept(":"))
            {
                do
                {
                    while (Peek.Text is "public" or "private" or "protected" or "virtual")
                        pos++;
                    var baseSpec = ParseSpecifiers();
                    bases.Add(MakeMember(null, baseSpec.Type, UdtType.FieldBaseClass, 0));
                }
                while (Accept(","));
            }
            var members = ParseUdtBody(bases);
            while (Peek.Text is "__attribute__" or "__declspec")
            {
                string word = Next().Text;
                alignment = ParseAttribute(word, out bool packed, alignment);
                if (packed)
                    attributes |= UdtType.UdtUnaligned;
            }
            bool isUnion = kind == ReferenceKind.Union;
            if (members.Any(m => m.Repr is not null))
                attributes |= UdtType.UdtMemberRepr;
            uint bits = attributes | GetAlignCode(alignment);
            int udtPack = pack;
            make = (c, v) => new UdtType(isUnion, members)
            {
                Pack = udtPack,
                Alignment = alignment,
                Attributes = attributes,
                Tah = new TypeAttributes(bits),
                IsConst = c,
                IsVolatile = v,
            };
        }
        if (name is null)
        {
            anonymousBody = true;
            return make;
        }
        output.Add(new ParsedDeclaration(name, make(false, false)));
        return MakeTagReference(kind, name);
    }

    private static Func<bool, bool, TilType> MakeTagReference(ReferenceKind kind, string name) =>
        (c, v) => new ReferenceType(kind, name, 0) { IsConst = c, IsVolatile = v };

    private int GetIntSize() => til?.Header.SizeInt is int size and > 0 ? size : 4;

    private static uint GetAlignCode(int alignment)
    {
        if (alignment <= 0)
            return 0;
        uint code = (uint)System.Numerics.BitOperations.Log2((uint)alignment) + 1;
        return code <= TypeAttributes.AlignMask ? code : throw new ArgumentOutOfRangeException(nameof(alignment));
    }

    private static UdtMember MakeMember(string? name, TilType type, uint attributes, int alignment, ValueRepr? repr = null)
    {
        uint bits = attributes | GetAlignCode(alignment);
        return new UdtMember(name, type)
        {
            Attributes = attributes,
            Alignment = alignment,
            MemberAttributes = new TypeAttributes(bits),
            Repr = repr,
        };
    }

    private UdtMember[] ParseUdtBody(List<UdtMember> members)
    {
        Expect("{");
        while (!Accept("}"))
        {
            if (Peek.Kind == TokenKind.Pragma)
            {
                ParsePragma(Next());
                continue;
            }
            if (Accept(";"))
                continue;
            int outputBefore = output.Count;
            var spec = ParseSpecifiers();
            if (Accept(";"))
            {
                // "struct foo {...};" inside a struct declares the tag only.
                bool tagOnly = spec.TagName is not null && output.Count > outputBefore;
                if (!tagOnly)
                    members.Add(MakeMember(null, spec.Type, 0, spec.Alignment));
                continue;
            }
            while (true)
            {
                var declarator = ParseDeclarator(DeclaratorContext.Member);
                var type = spec.ApplyHead(declarator.Apply(spec.Type));
                if (Accept(":"))
                    type = MakeBitfield(type, (int)ParseConstant([]));
                var repr = ParseRepr();
                members.Add(MakeMember(declarator.Name, type, 0, spec.Alignment, repr));
                if (Accept(";"))
                    break;
                Expect(",");
            }
        }
        return [.. members];
    }

    private BitfieldType MakeBitfield(TilType type, int width)
    {
        var resolved = Resolve(type);
        if (resolved is BasicType { Kind: TypeKind.Integer or TypeKind.Bool or TypeKind.Unknown } basic)
        {
            int size = basic.IsInt ? GetIntSize() : basic.Size != 0 ? basic.Size : GetIntSize();
            return new BitfieldType(width, basic.Sign == IntegerSign.Unsigned, size) { IsConst = type.IsConst, IsVolatile = type.IsVolatile };
        }
        if (resolved is EnumType e)
            return new BitfieldType(width, true, e.StorageSize != 0 ? e.StorageSize : GetIntSize());
        throw Error("bitfield type is not an integer");
    }

    // A typedef followed through the TIL, or the type itself.
    private TilType Resolve(TilType type)
    {
        for (int depth = 0; depth < 32 && type is ReferenceType reference && til is not null; depth++)
        {
            if (reference.Name is { } name && output.FindLast(d => d.Name == name) is { } declared)
            {
                type = declared.Type;
                continue;
            }
            if (!til.TryResolve(reference, out var owner, out int index))
                break;
            type = owner.GetType(index);
        }
        return type;
    }

    private static readonly string[] OffsetKindNames =
        ["OFF8", "OFF16", "OFF32", "LOW8", "LOW16", "HIGH8", "HIGH16", "VHIGH", "VLOW", "OFF64", "OFF8", "LOW32", "HIGH32"];

    private static readonly (uint Bit, string Name)[] OffsetFlagNames =
    [
        (0x10, "RVAOFF"), (0x20, "PASTEND"), (0x80, "NOBASE"), (0x100, "SUBTRACT"), (0x200, "SIGNEDOP"),
        (0x400, "NOZEROES"), (0x800, "NOONES"), (0x1000, "SELFREF"),
    ];

    // Member display attributes after the declarator: __hex, __offset(OFF32), __strlit(0x...).
    private ValueRepr? ParseRepr()
    {
        ulong bits = 0;
        uint info = 0;
        bool any = false;
        while (Peek.Kind == TokenKind.Identifier)
        {
            string word = Peek.Text;
            ulong kind = 0;
            switch (word)
            {
                case "__invbits":
                    bits |= 0x200;
                    break;
                case "__invsign":
                    bits |= 0x100;
                    break;
                case "__lzero":
                    bits |= 0x800;
                    break;
                case "__bin": kind = 1; break;
                case "__sbin": kind = 1; bits |= 0x400; break;
                case "__oct": kind = 2; break;
                case "__soct": kind = 2; bits |= 0x400; break;
                case "__hex": kind = 3; break;
                case "__shex": kind = 3; bits |= 0x400; break;
                case "__dec": kind = 4; bits |= 0x400; break;
                case "__udec": kind = 4; break;
                case "__float": kind = 5; break;
                case "__char": kind = 6; break;
                case "__segm": kind = 7; break;
                case "__offset":
                    pos++;
                    kind = 9;
                    info = ParseOffsetFlags();
                    bits = (bits & ~0xFUL) | kind;
                    any = true;
                    continue;
                case "__strlit":
                    pos++;
                    Expect("(");
                    info = (uint)ParseConstant([]);
                    Expect(")");
                    bits = (bits & ~0xFUL) | 0xA;
                    any = true;
                    continue;
                default:
                    goto done;
            }
            if (kind != 0)
                bits = (bits & ~0xFUL) | kind;
            any = true;
            pos++;
        }
        done:
        if (!any)
            return null;
        ulong? offsetBase = (bits & 0xF) == 9 && (info & 0x1010) == 0 ? 0 : null;
        return new ValueRepr(bits, info, 0, 0) { Base = offsetBase };
    }

    private uint ParseOffsetFlags()
    {
        Expect("(");
        uint flags = 0;
        do
        {
            var token = Next();
            int kind = Array.IndexOf(OffsetKindNames, token.Text);
            if (kind >= 0)
            {
                flags |= (uint)kind;
                continue;
            }
            int flag = Array.FindIndex(OffsetFlagNames, f => f.Name == token.Text);
            if (flag >= 0)
                flags |= OffsetFlagNames[flag].Bit;
            else if (token.Kind == TokenKind.Number)
                flags |= (uint)ParseNumber(token);
            else
                throw Error($"unknown offset kind '{token.Text}'", token);
        }
        while (Accept("|"));
        Expect(")");
        return flags;
    }

    private EnumMember[] ParseEnumBody(int storage)
    {
        Expect("{");
        int size = storage != 0 ? storage : til?.Header.SizeEnum is int s and > 0 ? s : 4;
        ulong mask = size >= 8 ? ulong.MaxValue : (1UL << (size * 8)) - 1;
        var members = new List<EnumMember>();
        var values = new Dictionary<string, ulong>(StringComparer.Ordinal);
        ulong next = 0;
        while (!Accept("}"))
        {
            var nameToken = Next();
            if (nameToken.Kind != TokenKind.Identifier)
                throw Error($"expected an enum member, found {Describe(nameToken)}", nameToken);
            ulong value = next;
            if (Accept("="))
                value = ParseConstant(values);
            value &= mask;
            values[nameToken.Text] = value;
            members.Add(new EnumMember(nameToken.Text, value));
            next = value + 1;
            if (!Accept(","))
            {
                Expect("}");
                break;
            }
        }
        return [.. members];
    }

    // ---- constant expressions

    private ulong ParseConstant(Dictionary<string, ulong> names) => ParseBinary(names, 0);

    private static int GetPrecedence(string op) => op switch
    {
        "|" => 1,
        "^" => 2,
        "&" => 3,
        "<<" or ">>" => 4,
        "+" or "-" => 5,
        "*" or "/" or "%" => 6,
        _ => -1,
    };

    private ulong ParseBinary(Dictionary<string, ulong> names, int minPrecedence)
    {
        ulong left = ParseUnary(names);
        while (Peek.Kind == TokenKind.Punct && GetPrecedence(Peek.Text) is int precedence && precedence > minPrecedence)
        {
            var op = Next();
            ulong right = ParseBinary(names, precedence);
            left = op.Text switch
            {
                "|" => left | right,
                "^" => left ^ right,
                "&" => left & right,
                "<<" => left << (int)right,
                ">>" => left >> (int)right,
                "+" => left + right,
                "-" => left - right,
                "*" => left * right,
                "/" => right == 0 ? throw Error("division by zero", op) : left / right,
                _ => right == 0 ? throw Error("division by zero", op) : left % right,
            };
        }
        return left;
    }

    private ulong ParseUnary(Dictionary<string, ulong> names)
    {
        var token = Next();
        if (token.Is("-"))
            return 0 - ParseUnary(names);
        if (token.Is("+"))
            return ParseUnary(names);
        if (token.Is("~"))
            return ~ParseUnary(names);
        if (token.Is("("))
        {
            ulong value = ParseConstant(names);
            Expect(")");
            return value;
        }
        if (token.Kind == TokenKind.Number)
            return ParseNumber(token);
        if (token.Kind == TokenKind.Identifier && names.TryGetValue(token.Text, out ulong named))
            return named;
        throw Error($"expected a constant, found {Describe(token)}", token);
    }

    private static ulong ParseNumber(Token token)
    {
        string text = token.Text;
        if (text.StartsWith('\''))
        {
            string body = text[1..^1];
            if (body.Length == 1)
                return body[0];
            throw Error($"unsupported character constant {text}", token);
        }
        text = text.TrimEnd('u', 'U', 'l', 'L');
        try
        {
            if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return ulong.Parse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            if (text.Length > 1 && text[0] == '0')
                return Convert.ToUInt64(text[1..], 8);
            return ulong.Parse(text, NumberStyles.None, CultureInfo.InvariantCulture);
        }
        catch (Exception e) when (e is FormatException or OverflowException or ArgumentException)
        {
            throw Error($"bad number '{token.Text}'", token);
        }
    }

    // ---- declarators

    private enum DeclaratorContext : byte
    {
        Top,
        Member,
        Parameter,
    }

    private readonly record struct FunctionHead(CallingConvention? Convention, FunctionAttributes Attributes)
    {
        public bool IsEmpty => Convention is null && Attributes == FunctionAttributes.None;
    }

    private sealed class Declarator
    {
        public string? Name;
        public bool IsHidden;
        public FunctionHead Head;

        // Pointers written before the head: "__cdecl *f" puts the head on the pointee, "*__cdecl f" on f.
        public int HeadPointerCount;
        public List<PointerType> Pointers = [];
        public List<Func<TilType, TilType>> Suffixes = [];
        public bool FirstSuffixIsFunction;
        public Declarator? Inner;
        public Func<FunctionType, FunctionHead, FunctionType>? ApplyHead;

        public string? GetName() => Name ?? Inner?.GetName();

        public bool GetHidden() => IsHidden || (Inner?.GetHidden() ?? false);

        public TilType Apply(TilType type)
        {
            bool headOnSuffix = FirstSuffixIsFunction && HeadPointerCount == Pointers.Count;
            if (!Head.IsEmpty && !headOnSuffix && type is FunctionType inner)
                type = ApplyHead!(inner, Head);
            foreach (var pointer in Pointers)
                type = Retarget(pointer, type);
            for (int i = Suffixes.Count - 1; i >= 0; i--)
                type = Suffixes[i](type);
            if (!Head.IsEmpty && headOnSuffix && type is FunctionType outer)
                type = ApplyHead!(outer, Head);
            return Inner is null ? type : Inner.Apply(type);
        }
    }

    private sealed class DeclaratorResult(Declarator declarator)
    {
        public string? Name => declarator.GetName();
        public bool IsHidden => declarator.GetHidden();
        public TilType Apply(TilType type) => declarator.Apply(type);
    }

    private static PointerType Retarget(PointerType template, TilType target) => new(target)
    {
        Width = template.Width,
        Modifier = template.Modifier,
        Closure = template.Closure,
        IsConst = template.IsConst,
        IsVolatile = template.IsVolatile,
        Tah = template.Tah,
    };

    // Pointer TAH: the modifier in bits 5-6, and the original declaration of an array argument.
    private static TypeAttributes GetPointerAttributes(PointerModifier modifier, TypeAttribute[]? extras = null) =>
        new((uint)modifier << 5, extras);

    // Attribute numbers are 0xAC then a dd value with its zero bytes stored as 0xAC.
    private static byte[] EncodeAttributeNumber(uint value)
    {
        Span<byte> buffer = stackalloc byte[PackedWriter.MaxDdLength];
        var writer = new PackedWriter(buffer);
        writer.WriteDd(value);
        byte[] result = [0xAC, .. writer.Written];
        for (int i = 1; i < result.Length; i++)
        {
            if (result[i] == 0)
                result[i] = 0xAC;
        }
        return result;
    }

    private static readonly BasicType ClosureType = new(TypeKind.Void, 0);

    private static CallingConvention? GetCallingConvention(string word) => word switch
    {
        "__cdecl" or "_cdecl" or "cdecl" => CallingConvention.Cdecl,
        "__stdcall" or "_stdcall" or "stdcall" => CallingConvention.Stdcall,
        "__pascal" or "_pascal" or "pascal" => CallingConvention.Pascal,
        "__fastcall" or "_fastcall" => CallingConvention.Fastcall,
        "__thiscall" => CallingConvention.Thiscall,
        "__swiftcall" => CallingConvention.Swift,
        "__golang" => CallingConvention.Golang,
        "__usercall" => CallingConvention.UserCall,
        "__userpurge" => CallingConvention.UserPurge,
        _ => null,
    };

    private DeclaratorResult ParseDeclarator(DeclaratorContext context) => new(ParseDeclaratorLevel(context));

    private Declarator ParseDeclaratorLevel(DeclaratorContext context)
    {
        var d = new Declarator { ApplyHead = (f, head) => Rebuild(f, head.Convention, head.Attributes) };
        CallingConvention? convention = null;
        var attributes = FunctionAttributes.None;
        while (true)
        {
            if (Accept("*"))
            {
                d.Pointers.Add(ParsePointerQualifiers());
                continue;
            }
            if (Peek.Kind != TokenKind.Identifier || IsNameAhead())
                break;
            string word = Peek.Text;
            if (GetCallingConvention(word) is { } cc)
            {
                convention = cc;
                d.HeadPointerCount = d.Pointers.Count;
            }
            else if (word == "__noreturn")
            {
                attributes |= FunctionAttributes.NoReturn;
                d.HeadPointerCount = d.Pointers.Count;
            }
            else if (word == "__pure")
            {
                attributes |= FunctionAttributes.Pure;
                d.HeadPointerCount = d.Pointers.Count;
            }
            else if (word is "__near" or "__far" or "__unaligned")
            {
            }
            else
                break;
            pos++;
        }
        d.Head = new FunctionHead(convention, attributes);

        if (Peek.Is("(") && IsNestedDeclarator(context))
        {
            pos++;
            d.Inner = ParseDeclaratorLevel(context);
            Expect(")");
        }
        else
        {
            if (Peek.Kind == TokenKind.Identifier && Peek.Text == "__hidden")
            {
                pos++;
                d.IsHidden = true;
            }
            if (Peek.Kind == TokenKind.Identifier && !IsReprKeyword(Peek.Text))
                d.Name = context == DeclaratorContext.Member ? Next().Text : TakeName();
        }

        while (true)
        {
            if (Peek.Kind == TokenKind.Location && PeekAhead(1).Is("("))
            {
                var location = ParseLocation(Next());
                pos++;
                AddFunctionSuffix(d, location);
                continue;
            }
            if (Accept("("))
            {
                AddFunctionSuffix(d, null);
                continue;
            }
            if (Accept("["))
            {
                uint count = Peek.Is("]") ? 0 : (uint)ParseConstant([]);
                Expect("]");
                if (d.Suffixes.Count == 0)
                    d.FirstSuffixIsFunction = false;
                d.Suffixes.Add(element => new ArrayType(element, count));
                continue;
            }
            break;
        }
        return d;
    }

    private static bool IsReprKeyword(string word) => word is "__hex" or "__dec" or "__udec" or "__shex" or "__bin" or "__sbin" or "__oct" or "__soct"
        or "__float" or "__char" or "__segm" or "__offset" or "__strlit" or "__invbits" or "__invsign" or "__lzero";

    private bool IsNestedDeclarator(DeclaratorContext context)
    {
        var next = PeekAhead(1);
        if (next.Is("*") || next.Is("(") || next.Is("&"))
            return true;
        if (next.Kind != TokenKind.Identifier)
            return false;
        if (IsDeclaratorKeyword(next.Text) || next.Text is "__near" or "__far")
            return true;
        return context != DeclaratorContext.Parameter;
    }

    private PointerType ParsePointerQualifiers()
    {
        bool isConst = false, isVolatile = false;
        var width = PointerWidth.Default;
        var modifier = PointerModifier.None;
        bool closure = false;
        while (Peek.Kind == TokenKind.Identifier)
        {
            switch (Peek.Text)
            {
                case "const":
                    isConst = true;
                    break;
                case "volatile":
                    isVolatile = true;
                    break;
                case "__near":
                    width = PointerWidth.Near;
                    break;
                case "__far":
                    width = PointerWidth.Far;
                    break;
                case "__closure":
                    closure = true;
                    break;
                case "__ptr32":
                    modifier = PointerModifier.Ptr32;
                    break;
                case "__ptr64":
                    modifier = PointerModifier.Ptr64;
                    break;
                case "__restrict":
                case "restrict":
                    modifier = PointerModifier.Restrict;
                    break;
                case "__unaligned":
                    break;
                default:
                    goto done;
            }
            pos++;
        }
        done:
        return new PointerType(ClosureType)
        {
            Width = width,
            Modifier = modifier,
            Closure = closure ? ClosureType : null,
            IsConst = isConst,
            IsVolatile = isVolatile,
            Tah = GetPointerAttributes(modifier),
        };
    }

    private ArgLocation ParseLocation(Token token)
    {
        if (registers is null)
            throw Error("argument locations need register names", token);
        try
        {
            return registers.ParseLocation(token.Text);
        }
        catch (FormatException e)
        {
            throw Error(e.Message, token);
        }
        catch (OverflowException e)
        {
            throw Error(e.Message, token);
        }
    }

    // After "(": the parameter list up to ")".
    private void AddFunctionSuffix(Declarator d, ArgLocation? returnLocation)
    {
        var args = new List<FunctionArg>();
        bool ellipsis = false, voidArg = false;
        if (Peek.Is("void") && PeekAhead(1).Is(")"))
        {
            pos++;
            voidArg = true;
        }
        while (!Peek.Is(")"))
        {
            if (Accept("..."))
            {
                ellipsis = true;
                break;
            }
            args.Add(ParseParameter());
            if (!Accept(","))
                break;
        }
        Expect(")");
        if (d.Suffixes.Count == 0)
            d.FirstSuffixIsFunction = true;
        var argArray = args.ToArray();
        // Stack locations are only written for functions with explicit locations.
        bool explicitStack = returnLocation is { Kind: ArgLocationKind.Stack } || argArray.Any(a => a.Location is { Kind: ArgLocationKind.Stack });
        d.Suffixes.Add(returnType =>
        {
            var cc = ellipsis ? CallingConvention.Ellipsis : voidArg ? CallingConvention.VoidArg : CallingConvention.Unknown;
            var attributes = explicitStack ? FunctionAttributes.ExplicitLocations : FunctionAttributes.None;
            return new FunctionType(cc, returnType, argArray)
            {
                ReturnLocation = returnLocation,
                Attributes = attributes,
                RawAttributes = (uint)attributes,
            };
        });
    }

    private FunctionArg ParseParameter()
    {
        var spec = ParseSpecifiers();
        var declarator = ParseDeclarator(DeclaratorContext.Parameter);
        ArgLocation? location = null;
        if (Peek.Kind == TokenKind.Location)
            location = ParseLocation(Next());
        var type = spec.ApplyHead(declarator.Apply(spec.Type));
        uint flags = declarator.IsHidden ? FunctionArg.HiddenFlag : 0;
        if (type is ArrayType array)
        {
            type = new PointerType(array.Element)
            {
                OriginalArrayCount = array.Count,
                IsConst = array.IsConst,
                IsVolatile = array.IsVolatile,
                Tah = GetPointerAttributes(PointerModifier.None, [new TypeAttribute("__org_arrdim", EncodeAttributeNumber(array.Count))]),
            };
            flags |= FunctionArg.ArrayFlag;
        }
        else if (type is ReferenceType { ReferenceKind: ReferenceKind.Typedef, Name: { } typedefName } reference && Resolve(reference) is ArrayType typedefArray)
        {
            type = new PointerType(typedefArray.Element)
            {
                OriginalTypedef = typedefName,
                IsConst = reference.IsConst,
                IsVolatile = reference.IsVolatile,
                Tah = GetPointerAttributes(PointerModifier.None, [new TypeAttribute("__org_typedef", System.Text.Encoding.UTF8.GetBytes(typedefName))]),
            };
            flags |= FunctionArg.ArrayFlag;
        }
        return new FunctionArg(declarator.Name, type) { Location = location, Flags = flags };
    }

    // A function with a calling convention or attributes written before its name.
    private static FunctionType Rebuild(FunctionType f, CallingConvention? convention, FunctionAttributes added)
    {
        var cc = f.CallingConvention;
        if (convention is { } explicitConvention)
        {
            bool special = explicitConvention is CallingConvention.UserCall or CallingConvention.UserPurge;
            cc = f.CallingConvention == CallingConvention.Ellipsis
                ? explicitConvention == CallingConvention.UserCall ? CallingConvention.UserVars : special ? explicitConvention : CallingConvention.Ellipsis
                : explicitConvention;
        }
        var attributes = f.Attributes | added;
        return new FunctionType(cc, f.ReturnType, f.Args)
        {
            ReturnLocation = f.ReturnLocation,
            Attributes = attributes,
            RawAttributes = (uint)attributes,
            IsConst = f.IsConst,
            IsVolatile = f.IsVolatile,
        };
    }
}
