using System.Globalization;
using System.Text;

namespace IdbParser.Til;

public enum RegisterSet : byte
{
    /// <summary>No table: registers print as R + number.</summary>
    Unknown,

    /// <summary>IDA processor "metapc" (x86, x64).</summary>
    X86,

    /// <summary>IDA processor "ARM" (ARM and AArch64).</summary>
    Arm,
}

/// <summary>
/// Register names of a processor in IDA's numbering, and argument locations printed as IDA prints them
/// after '@' (spec TIL "Argument locations").
/// </summary>
public sealed class RegisterNames
{
    private const string X86Table =
        "ax cx dx bx sp bp si di r8 r9 r10 r11 r12 r13 r14 r15 al cl dl bl ah ch dh bh spl bpl sil dil ip es cs ss ds fs gs " +
        "cf zf sf of pf af tf if df efl st0 st1 st2 st3 st4 st5 st6 st7 fpctrl fpstat fptags mm0 mm1 mm2 mm3 mm4 mm5 mm6 mm7 " +
        "xmm0 xmm1 xmm2 xmm3 xmm4 xmm5 xmm6 xmm7 xmm8 xmm9 xmm10 xmm11 xmm12 xmm13 xmm14 xmm15 mxcsr " +
        "ymm0 ymm1 ymm2 ymm3 ymm4 ymm5 ymm6 ymm7 ymm8 ymm9 ymm10 ymm11 ymm12 ymm13 ymm14 ymm15 bnd0 bnd1 bnd2 bnd3 " +
        "xmm16 xmm17 xmm18 xmm19 xmm20 xmm21 xmm22 xmm23 xmm24 xmm25 xmm26 xmm27 xmm28 xmm29 xmm30 xmm31 " +
        "ymm16 ymm17 ymm18 ymm19 ymm20 ymm21 ymm22 ymm23 ymm24 ymm25 ymm26 ymm27 ymm28 ymm29 ymm30 ymm31 " +
        "zmm0 zmm1 zmm2 zmm3 zmm4 zmm5 zmm6 zmm7 zmm8 zmm9 zmm10 zmm11 zmm12 zmm13 zmm14 zmm15 " +
        "zmm16 zmm17 zmm18 zmm19 zmm20 zmm21 zmm22 zmm23 zmm24 zmm25 zmm26 zmm27 zmm28 zmm29 zmm30 zmm31 k0 k1 k2 k3 k4 k5 k6 k7";

    private const string ArmTable =
        "R0 R1 R2 R3 R4 R5 R6 R7 R8 R9 R10 R11 R12 SP LR PC CPSR CPSR_flg SPSR SPSR_flg T CS DS acc0 FPSID FPSCR FPEXC FPINST " +
        "FPINST2 MVFR0 MVFR1 APSR IAPSR EAPSR XPSR IPSR EPSR IEPSR MSP PSP PRIMASK BASEPRI BASEPRI_MAX FAULTMASK CONTROL " +
        "Q0 Q1 Q2 Q3 Q4 Q5 Q6 Q7 Q8 Q9 Q10 Q11 Q12 Q13 Q14 Q15 " +
        "D0 D1 D2 D3 D4 D5 D6 D7 D8 D9 D10 D11 D12 D13 D14 D15 D16 D17 D18 D19 D20 D21 D22 D23 D24 D25 D26 D27 D28 D29 D30 D31 " +
        "S0 S1 S2 S3 S4 S5 S6 S7 S8 S9 S10 S11 S12 S13 S14 S15 S16 S17 S18 S19 S20 S21 S22 S23 S24 S25 S26 S27 S28 S29 S30 S31 " +
        "CF ZF NF VF X0 X1 X2 X3 X4 X5 X6 X7 X8 X9 X10 X11 X12 X13 X14 X15 X16 X17 X18 X19 X20 X21 X22 X23 X24 X25 X26 X27 " +
        "X28 X29 X30 XZR SP PC V0 V1 V2 V3 V4 V5 V6 V7 V8 V9 V10 V11 V12 V13 V14 V15 V16 V17 V18 V19 V20 V21 V22 V23 V24 V25 " +
        "V26 V27 V28 V29 V30 V31";

    private const int ArmX0 = 129;
    private const int ArmXzr = 160;
    private const int ArmV0 = 163;
    private const int ArmV31 = 194;
    private const int X86GeneralCount = 16;

    private static readonly string[] X86Names = X86Table.Split(' ');
    private static readonly string[] ArmNames = ArmTable.Split(' ');
    private static readonly string[] X86Low8 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];

    private readonly string[] names;

    public RegisterNames(RegisterSet set, int pointerSize)
    {
        Set = set;
        PointerSize = pointerSize;
        names = set switch { RegisterSet.X86 => X86Names, RegisterSet.Arm => ArmNames, _ => [] };
    }

    public RegisterSet Set { get; }

    /// <summary>Size in bytes of a general register when no size is given (x86 eax or rax).</summary>
    public int PointerSize { get; }

    /// <summary>Names for an IDA processor name ("metapc", "ARM"); other processors print R + number.</summary>
    public static RegisterNames ForProcessor(string processor, int pointerSize) =>
        new(processor.ToLowerInvariant() switch { "metapc" => RegisterSet.X86, "arm" or "armb" => RegisterSet.Arm, _ => RegisterSet.Unknown }, pointerSize);

    /// <summary>Name of register number <paramref name="register"/> holding <paramref name="size"/> bytes; 0 is the full register.</summary>
    public string GetName(int register, int size = 0)
    {
        if (register < 0 || register >= names.Length)
            return "R" + register.ToString(CultureInfo.InvariantCulture);
        return Set switch
        {
            RegisterSet.X86 when register < X86GeneralCount => GetX86GeneralName(register, size == 0 ? PointerSize : size),
            RegisterSet.Arm when register is >= ArmX0 and <= ArmXzr && size is > 0 and <= 4 => register == ArmXzr ? "WZR" : "W" + (register - ArmX0),
            RegisterSet.Arm when register is >= ArmV0 and <= ArmV31 => GetArmVectorPrefix(size) + (register - ArmV0),
            _ => names[register],
        };
    }

    private string GetX86GeneralName(int register, int size)
    {
        string word = names[register];
        if (register >= 8)
            return size switch { 1 => word + "b", 2 => word + "w", 4 => word + "d", _ => word };
        return size switch { 1 => X86Low8[register], 2 => word, 4 => "e" + word, _ => "r" + word };
    }

    private static string GetArmVectorPrefix(int size) => size switch { 1 => "B", 2 => "H", 4 => "S", 8 => "D", _ => "Q" };

    private Dictionary<string, (int Register, int Size)>? registersByName;

    /// <summary>Register number and size in bytes (0 when the name has no size) of a name <see cref="GetName"/> returns, or "R" + number.</summary>
    public bool TryParseRegister(string name, out int register, out int size)
    {
        if (registersByName is null)
        {
            var map = new Dictionary<string, (int, int)>(StringComparer.Ordinal);
            int[] sizes = [4, 8, 2, 1, 16, 0];
            for (int r = 0; r < names.Length; r++)
            {
                foreach (int s in sizes)
                    map.TryAdd(GetName(r, s), (r, s));
            }
            registersByName = map;
        }
        if (registersByName.TryGetValue(name, out var found))
        {
            (register, size) = found;
            return true;
        }
        size = 0;
        register = 0;
        return name.Length > 1 && name[0] == 'R' && int.TryParse(name.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture, out register);
    }

    /// <summary>Parses a location in the form <see cref="FormatLocation"/> writes; throws <see cref="FormatException"/>.</summary>
    public ArgLocation ParseLocation(string text) => ParseLocation(text.Trim(), out _);

    private ArgLocation ParseLocation(string text, out int size)
    {
        var inv = CultureInfo.InvariantCulture;
        size = 0;
        int comma = text.IndexOf(',');
        int colon = text.IndexOf(':');
        if (comma >= 0 || (colon > 0 && char.IsAsciiDigit(text[0])))
        {
            var parts = new List<ArgLocationPart>();
            foreach (string piece in text.Split(',', StringSplitOptions.TrimEntries))
            {
                int split = piece.IndexOf(':');
                if (split <= 0)
                    throw new FormatException($"scattered location part '{piece}' has no offset");
                int offset = int.Parse(piece.AsSpan(0, split), NumberStyles.Integer, inv);
                var location = ParseLocation(piece[(split + 1)..], out int partSize);
                parts.Add(new ArgLocationPart(location, offset, partSize));
            }
            return new ArgLocation { Kind = ArgLocationKind.Scattered, Parts = [.. parts] };
        }
        if (text.StartsWith('^'))
        {
            int dot = text.IndexOf('.');
            long offset = long.Parse(text.AsSpan(1, (dot < 0 ? text.Length : dot) - 1), NumberStyles.Integer, inv);
            if (dot >= 0)
                size = int.Parse(text.AsSpan(dot + 1), NumberStyles.Integer, inv);
            return ArgLocation.FromStack(offset);
        }
        if (text.StartsWith('@'))
            return new ArgLocation { Kind = ArgLocationKind.Static, Offset = (long)ulong.Parse(text.AsSpan(1), NumberStyles.HexNumber, inv) };
        if (text.StartsWith('[') && text.EndsWith(']'))
        {
            int sign = text.IndexOfAny(['+', '-']);
            if (sign < 0)
                throw new FormatException($"register-relative location '{text}' has no displacement");
            int register = GetRegister(text[1..sign]);
            long displacement = (long)ulong.Parse(text.AsSpan(sign + 1, text.Length - sign - 2), NumberStyles.HexNumber, inv);
            return new ArgLocation { Kind = ArgLocationKind.RegisterRelative, Register = register, Offset = text[sign] == '-' ? -displacement : displacement };
        }
        if (colon > 0)
        {
            int high = GetRegister(text[..colon], out int highSize);
            int low = GetRegister(text[(colon + 1)..], out int lowSize);
            size = highSize + lowSize;
            return ArgLocation.FromRegisterPair(low, high);
        }
        int caret = text.IndexOf('^');
        if (caret > 0)
        {
            int dot = text.IndexOf('.', caret);
            int register = GetRegister(text[..caret]);
            int offset = int.Parse(text.AsSpan(caret + 1, (dot < 0 ? text.Length : dot) - caret - 1), NumberStyles.Integer, inv);
            if (dot >= 0)
                size = int.Parse(text.AsSpan(dot + 1), NumberStyles.Integer, inv);
            return ArgLocation.FromRegister(register, offset);
        }
        return ArgLocation.FromRegister(GetRegister(text, out size));
    }

    private int GetRegister(string name) => GetRegister(name, out _);

    private int GetRegister(string name, out int size) =>
        TryParseRegister(name.Trim(), out int register, out size) ? register : throw new FormatException($"unknown register '{name}'");


    /// <summary>
    /// The location of a <paramref name="size"/>-byte value as IDA writes it inside @&lt;...&gt;: "X0", "rdx:rax",
    /// "rax^2.8", "^8.4" (stack), "[rsp+8]", "@140040000", "0:ecx, 4:^8.4".
    /// </summary>
    public string FormatLocation(ArgLocation location, int size)
    {
        var sb = new StringBuilder();
        AppendLocation(sb, location, size);
        return sb.ToString();
    }

    private void AppendLocation(StringBuilder sb, ArgLocation location, int size)
    {
        var inv = CultureInfo.InvariantCulture;
        switch (location.Kind)
        {
            case ArgLocationKind.Register when location.RegisterOffset != 0:
                sb.Append(GetName(location.Register)).Append('^').Append(location.RegisterOffset.ToString(inv)).Append('.').Append(size.ToString(inv));
                break;
            case ArgLocationKind.Register:
                sb.Append(GetName(location.Register, size));
                break;
            case ArgLocationKind.RegisterPair:
                sb.Append(GetName(location.Register2, size / 2)).Append(':').Append(GetName(location.Register, size / 2));
                break;
            case ArgLocationKind.Stack:
                sb.Append('^').Append(location.Offset.ToString(inv)).Append('.').Append(size.ToString(inv));
                break;
            case ArgLocationKind.RegisterRelative:
                sb.Append('[').Append(GetName(location.Register)).Append(location.Offset < 0 ? '-' : '+')
                    .Append(((ulong)Math.Abs(location.Offset)).ToString("X", inv)).Append(']');
                break;
            case ArgLocationKind.Static:
                sb.Append('@').Append(((ulong)location.Offset).ToString("X", inv));
                break;
            case ArgLocationKind.Scattered:
                var parts = location.Parts ?? [];
                for (int i = 0; i < parts.Length; i++)
                {
                    if (i > 0)
                        sb.Append(", ");
                    sb.Append(parts[i].Offset.ToString(inv)).Append(':');
                    AppendLocation(sb, parts[i].Location, parts[i].Size);
                }
                break;
            default:
                sb.Append('?');
                break;
        }
    }
}
