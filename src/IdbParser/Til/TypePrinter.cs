using System.Globalization;
using System.Text;

namespace IdbParser.Til;

/// <summary>Prints decoded types as one-line C declarations, close to IDA's own output.</summary>
public sealed class TypePrinter(TilFile til)
{
    /// <summary>Register names for usercall argument locations (@&lt;...&gt;); null prints no locations.</summary>
    public RegisterNames? Registers { get; init; }

    /// <summary>
    /// "type name;" with structs, unions and enums written out in full. A reference at the top level
    /// prints as its name, or as the referenced definition when <paramref name="expandReference"/> is set.
    /// </summary>
    public string PrintDeclaration(string name, TilType type, bool expandReference = false)
    {
        if (type is ReferenceType reference)
        {
            if (expandReference && til.TryResolve(reference, out var owner, out int index))
            {
                // const on a typedef of a pointer makes the pointer const.
                var target = owner.GetType(index);
                if (target is PointerType pointer && (reference.IsConst || reference.IsVolatile))
                    return new TypePrinter(owner).PrintDeclaration(name, pointer.WithModifiers(reference.IsConst, reference.IsVolatile));
                return GetModifiers(reference) + new TypePrinter(owner).PrintDeclaration(name, target);
            }
            // IDA prints a named typedef without the modifiers of its target.
            return Join(GetReferenceName(reference), name) + ";";
        }
        var sb = new StringBuilder();
        if (type is FunctionType { Attributes: var attributes } && (attributes & FunctionAttributes.Static) != 0)
            sb.Append("static ");
        AppendType(sb, type, name, definition: true);
        sb.Append(';');
        return sb.ToString();
    }

    /// <summary>The type alone, as in a cast: "struct _GUID *".</summary>
    public string PrintType(TilType type)
    {
        var sb = new StringBuilder();
        AppendType(sb, type, "", definition: false);
        return sb.ToString();
    }

    private static string Join(string type, string declarator) =>
        declarator.Length == 0 ? type : declarator[0] == '[' ? type + declarator : type + " " + declarator;

    private static string GetModifiers(TilType type) => (type.IsConst, type.IsVolatile) switch
    {
        (true, true) => "const volatile ",
        (true, false) => "const ",
        (false, true) => "volatile ",
        _ => "",
    };

    private void AppendType(StringBuilder sb, TilType type, string declarator, bool definition)
    {
        switch (type)
        {
            case BasicType basic:
                sb.Append(GetModifiers(type)).Append(Join(GetBasicName(basic), declarator));
                break;
            case ReferenceType reference:
                sb.Append(GetModifiers(type));
                if (reference.ReferenceKind != ReferenceKind.Typedef)
                    sb.Append(GetKeyword(reference.ReferenceKind)).Append(' ');
                sb.Append(Join(GetReferenceName(reference), declarator));
                break;
            case PointerType pointer:
                AppendType(sb, pointer.Target, GetPointerDeclarator(pointer, declarator), definition);
                break;
            case ArrayType array:
                string inner = declarator.StartsWith('*') ? "(" + declarator + ")" : declarator;
                inner += array.Count == 0 ? "[]" : "[" + array.Count.ToString(CultureInfo.InvariantCulture) + "]";
                AppendType(sb, array.Element, inner, definition);
                break;
            case FunctionType function:
                AppendFunction(sb, function, declarator, definition);
                break;
            case BitfieldType bitfield:
                sb.Append(GetModifiers(type))
                    .Append(Join(GetBitfieldStorageName(bitfield), declarator))
                    .Append(" : ").Append(bitfield.Width.ToString(CultureInfo.InvariantCulture));
                break;
            case UdtType udt:
                sb.Append(GetModifiers(type));
                AppendUdt(sb, udt);
                if (declarator.Length > 0)
                    sb.Append(' ').Append(declarator);
                break;
            case EnumType e:
                sb.Append(GetModifiers(type));
                AppendEnum(sb, e);
                if (declarator.Length > 0)
                    sb.Append(' ').Append(declarator);
                break;
        }
    }

    private static string GetPointerDeclarator(PointerType pointer, string declarator)
    {
        var sb = new StringBuilder("*");
        var parts = new List<string>(4);
        if (pointer.Width == PointerWidth.Near)
            parts.Add("__near");
        else if (pointer.Width == PointerWidth.Far)
            parts.Add("__far");
        if (pointer.Closure is not null)
            parts.Add("__closure");
        switch (pointer.Modifier)
        {
            case PointerModifier.Ptr32:
                parts.Add("__ptr32");
                break;
            case PointerModifier.Ptr64:
                parts.Add("__ptr64");
                break;
            case PointerModifier.Restrict:
                parts.Add("__restrict");
                break;
        }
        if (pointer.IsConst)
            parts.Add("const");
        if (pointer.IsVolatile)
            parts.Add("volatile");
        sb.AppendJoin(' ', parts);
        if (declarator.Length > 0)
        {
            if (parts.Count > 0)
                sb.Append(' ');
            sb.Append(declarator);
        }
        return sb.ToString();
    }

    // An argument declared as an array is stored as a pointer; IDA prints the original declaration.
    private void AppendArg(StringBuilder sb, FunctionArg arg)
    {
        string name = arg.Name ?? "";
        if ((arg.Flags & FunctionArg.HiddenFlag) != 0)
            name = name.Length > 0 ? "__hidden " + name : "__hidden";
        if (arg.Type is PointerType pointer && (arg.Flags & FunctionArg.ArrayFlag) != 0)
        {
            if (pointer.OriginalTypedef is { } typedefName)
            {
                sb.Append(GetModifiers(pointer)).Append(Join(typedefName, name));
                return;
            }
            if (pointer.OriginalArrayCount is uint count)
            {
                AppendType(sb, new ArrayType(pointer.Target, count), name, false);
                return;
            }
        }
        AppendType(sb, arg.Type, name, false);
    }

    private void AppendFunction(StringBuilder sb, FunctionType function, string declarator, bool definition)
    {
        var head = new StringBuilder();
        string cc = GetCallingConventionName(function.CallingConvention);
        if (cc.Length > 0)
            head.Append(cc).Append(' ');
        if ((function.Attributes & FunctionAttributes.NoReturn) != 0)
            head.Append("__noreturn ");
        if ((function.Attributes & FunctionAttributes.Pure) != 0)
            head.Append("__pure ");
        string inner = declarator.StartsWith('*') ? "(" + head + declarator + ")" : head + declarator;
        inner = inner.TrimEnd();
        bool explicitStack = (function.Attributes & FunctionAttributes.ExplicitLocations) != 0;
        inner += FormatLocation(function.ReturnLocation, function.ReturnType, explicitStack);

        var args = new StringBuilder("(");
        for (int i = 0; i < function.Args.Length; i++)
        {
            if (i > 0)
                args.Append(", ");
            AppendArg(args, function.Args[i]);
            args.Append(FormatLocation(function.Args[i].Location, function.Args[i].Type, explicitStack));
        }
        if (function.HasEllipsis)
            args.Append(function.Args.Length > 0 ? ", ..." : "...");
        else if (function.Args.Length == 0 && function.CallingConvention == CallingConvention.VoidArg)
            args.Append("void");
        args.Append(')');
        AppendType(sb, function.ReturnType, inner + args, definition);
    }

    // IDA leaves out stack locations unless the function has FTI_EXPLOCS.
    private string FormatLocation(ArgLocation? location, TilType type, bool explicitStack)
    {
        if (Registers is null || location is not { } loc || loc.Kind == ArgLocationKind.None || type is BasicType { Kind: TypeKind.Void })
            return "";
        if (loc.Kind == ArgLocationKind.Stack && !explicitStack)
            return "";
        long size = TypeLayout.GetSize(til, type);
        return "@<" + Registers.FormatLocation(loc, size > 0 ? (int)size : 0) + ">";
    }

    private string GetAlignAttribute(int alignment) =>
        til.Compiler == CompilerId.Gnu
            ? "__attribute__((aligned(" + alignment.ToString(CultureInfo.InvariantCulture) + ")))"
            : "__declspec(align(" + alignment.ToString(CultureInfo.InvariantCulture) + "))";

    private void AppendUdt(StringBuilder sb, UdtType udt)
    {
        sb.Append(udt.IsUnion ? "union" : "struct");
        // IDA also prints __cppobj for a struct with a base class.
        if ((udt.Attributes & UdtType.UdtCppObject) != 0 || udt.Members is [{ IsBaseClass: true }, ..])
            sb.Append(" __cppobj");
        if ((udt.Attributes & UdtType.UdtUnaligned) != 0)
            sb.Append(" __attribute__((packed))");
        if (udt.Alignment > 0)
            sb.Append(' ').Append(GetAlignAttribute(udt.Alignment));
        int first = 0;
        while (first < udt.Members.Length && udt.Members[first].IsBaseClass)
        {
            sb.Append(first == 0 ? " : " : ", ");
            AppendType(sb, udt.Members[first].Type, "", false);
            first++;
        }
        sb.Append(" {");
        for (int i = first; i < udt.Members.Length; i++)
        {
            var member = udt.Members[i];
            if (member.Alignment > 0)
                sb.Append(GetAlignAttribute(member.Alignment)).Append(' ');
            // An unnamed member of an anonymous struct or union type is written out in place.
            if (member.Name is null && member.Type is ReferenceType reference && til.TryResolve(reference, out var owner, out int index)
                && owner.GetType(index) is UdtType inner)
                new TypePrinter(owner).AppendType(sb, inner, "", false);
            else
                AppendType(sb, member.Type, member.Name ?? "", false);
            if (member.Repr is ValueRepr repr)
                AppendRepr(sb, repr);
            sb.Append(';');
        }
        sb.Append('}');
    }

    private static void AppendRepr(StringBuilder sb, ValueRepr repr)
    {
        bool signed = (repr.Bits & 0x400) != 0;
        if ((repr.Bits & 0x200) != 0)
            sb.Append(" __invbits");
        if ((repr.Bits & 0x100) != 0)
            sb.Append(" __invsign");
        if ((repr.Bits & 0x800) != 0)
            sb.Append(" __lzero");
        switch (repr.GetKind())
        {
            case 1:
                sb.Append(signed ? " __sbin" : " __bin");
                break;
            case 2:
                sb.Append(signed ? " __soct" : " __oct");
                break;
            case 3:
                sb.Append(signed ? " __shex" : " __hex");
                break;
            case 4:
                sb.Append(signed ? " __dec" : " __udec");
                break;
            case 5:
                sb.Append(" __float");
                break;
            case 6:
                sb.Append(" __char");
                break;
            case 7:
                sb.Append(" __segm");
                break;
            case 9:
                AppendOffset(sb, repr.Info);
                break;
            case 0xA:
                sb.Append(" __strlit(0x").Append(repr.Info.ToString("X8", CultureInfo.InvariantCulture)).Append(')');
                break;
        }
    }

    private static readonly string[] ReferenceTypeNames =
        ["OFF8", "OFF16", "OFF32", "LOW8", "LOW16", "HIGH8", "HIGH16", "VHIGH", "VLOW", "OFF64", "OFF8", "LOW32", "HIGH32"];

    private static void AppendOffset(StringBuilder sb, uint flags)
    {
        uint kind = flags & 0xF;
        sb.Append(" __offset(").Append(kind < ReferenceTypeNames.Length ? ReferenceTypeNames[kind] : kind.ToString(CultureInfo.InvariantCulture));
        (uint Bit, string Name)[] names =
        [
            (0x10, "RVAOFF"), (0x20, "PASTEND"), (0x80, "NOBASE"), (0x100, "SUBTRACT"), (0x200, "SIGNEDOP"),
            (0x400, "NOZEROES"), (0x800, "NOONES"), (0x1000, "SELFREF"),
        ];
        foreach (var (bit, name) in names)
        {
            if ((flags & bit) != 0)
                sb.Append('|').Append(name);
        }
        sb.Append(')');
    }

    private void AppendEnum(StringBuilder sb, EnumType e)
    {
        sb.Append("enum");
        if (e.IsBitmask)
            sb.Append(" __bitmask");
        switch (e.Format)
        {
            case EnumFormat.Char:
                sb.Append(" __char");
                break;
            case EnumFormat.SignedDecimal:
                sb.Append(" __dec");
                break;
            case EnumFormat.UnsignedDecimal:
                sb.Append(" __udec");
                break;
        }
        int size = e.StorageSize != 0 ? e.StorageSize : TypeLayout.GetDefaultEnumSize(til.Header);
        bool signed = (e.Attributes & EnumType.EnumSigned) != 0;
        bool unsigned = (e.Attributes & EnumType.EnumUnsigned) != 0;
        if (e.StorageSize != 0 || signed || unsigned)
            sb.Append(" : ").Append(unsigned ? "unsigned " : "").Append(GetSizedIntName(size));
        sb.Append(" {");
        foreach (var member in e.Members)
        {
            // IDA marks the values of 8-byte enums with an LL suffix.
            sb.Append(member.Name).Append(" = ").Append(FormatEnumValue(e, member.Value, size)).Append(size == 8 ? "LL," : ",");
        }
        sb.Append('}');
    }

    private static string FormatEnumValue(EnumType e, ulong value, int size)
    {
        switch (e.Format)
        {
            case EnumFormat.SignedDecimal:
                int shift = 64 - size * 8;
                long signedValue = shift is > 0 and < 64 ? (long)(value << shift) >> shift : (long)value;
                return signedValue.ToString(CultureInfo.InvariantCulture);
            case EnumFormat.UnsignedDecimal:
                return value.ToString(CultureInfo.InvariantCulture);
            default:
                return "0x" + value.ToString("X", CultureInfo.InvariantCulture);
        }
    }

    private static string GetSizedIntName(int size) => size switch
    {
        1 => "__int8",
        2 => "__int16",
        4 => "__int32",
        8 => "__int64",
        16 => "__int128",
        _ => "int",
    };

    private static string GetBitfieldStorageName(BitfieldType bitfield) =>
        (bitfield.IsUnsigned ? "unsigned " : "") + GetSizedIntName(bitfield.StorageSize);

    private static string GetKeyword(ReferenceKind kind) => kind switch
    {
        ReferenceKind.Struct => "struct",
        ReferenceKind.Union => "union",
        ReferenceKind.Enum => "enum",
        _ => "",
    };

    private string GetReferenceName(ReferenceType reference)
    {
        if (reference.Name is not null)
            return reference.Name;
        int index = til.IndexOfOrdinal(reference.Ordinal);
        return index >= 0 ? Encoding.UTF8.GetString(til.Types.GetName(index)) : "#" + reference.Ordinal.ToString(CultureInfo.InvariantCulture);
    }

    private static string GetCallingConventionName(CallingConvention cc) => cc switch
    {
        CallingConvention.Cdecl => "__cdecl",
        CallingConvention.Stdcall => "__stdcall",
        CallingConvention.Pascal => "__pascal",
        CallingConvention.Fastcall => "__fastcall",
        CallingConvention.Thiscall => "__thiscall",
        CallingConvention.Swift => "__swiftcall",
        CallingConvention.Golang => "__golang",
        CallingConvention.UserCall => "__usercall",
        CallingConvention.UserPurge => "__userpurge",
        CallingConvention.UserVars => "__usercall",
        _ => "",
    };

    private static string GetBasicName(BasicType basic)
    {
        switch (basic.Kind)
        {
            case TypeKind.Void:
                return "void";
            case TypeKind.Unknown:
                return basic.Size switch
                {
                    1 => "_BYTE",
                    2 => "_WORD",
                    4 => "_DWORD",
                    8 => "_QWORD",
                    16 => "_OWORD",
                    _ => "_UNKNOWN",
                };
            case TypeKind.Bool:
                return basic.Size switch
                {
                    1 => "_BOOL1",
                    2 => "_BOOL2",
                    4 => "_BOOL4",
                    8 => "_BOOL8",
                    _ => "bool",
                };
            case TypeKind.Float:
                if (basic.IsLongDouble)
                    return "long double";
                if (basic.IsSpecialFloat)
                    return "_TBYTE";
                return basic.Size == 8 ? "double" : "float";
            default:
                if (basic.IsChar)
                    return "char";
                if (basic.IsSegmentRegister)
                    return "_SEG";
                string name = basic.IsInt ? "int" : GetSizedIntName(basic.Size);
                return basic.Sign switch
                {
                    IntegerSign.Signed => "signed " + name,
                    IntegerSign.Unsigned => "unsigned " + name,
                    _ => name,
                };
        }
    }
}
