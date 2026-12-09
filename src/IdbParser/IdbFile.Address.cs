using IdbParser.Database;
using IdbParser.Netnodes;
using IdbParser.Til;

namespace IdbParser;

public sealed partial class IdbFile
{
    private const ulong TypeInfoIndex = 0x3000;
    private const ulong TypeInfoEnd = 0x4000;
    private const ulong SwitchIndex = 8;

    /// <summary>Register names of the database's processor, for printing usercall argument locations.</summary>
    public RegisterNames Registers => RegisterNames.ForProcessor(Info.Processor, LocalTypes?.PointerSize is > 0 and int size ? size : Netnodes.WordSize);

    /// <summary>
    /// Stored type string and field names of a function or data item (spec "Address nodes", supvals 0x3000+),
    /// without the trailing NUL. False when the address has no type.
    /// </summary>
    public bool TryGetAddressTypeBytes(ulong ea, out byte[] typeString, out byte[] fieldNames)
    {
        var node = Netnodes.GetNode(ea + Info.NetDelta);
        var type = new List<byte>();
        var names = new List<byte>();
        bool typeDone = false, namesDone = false;
        for (ulong index = TypeInfoIndex; index < TypeInfoEnd && !(typeDone && namesDone); index += 2)
        {
            typeDone = typeDone || !AppendChunk(node, index, type);
            namesDone = namesDone || !AppendChunk(node, index + 1, names);
        }
        typeString = CutAtNul(type);
        fieldNames = CutAtNul(names);
        return typeString.Length > 0;
    }

    private static bool AppendChunk(Netnode node, ulong index, List<byte> output)
    {
        if (!node.TryGetSupval(index, out var value))
            return false;
        output.AddRange(value);
        return true;
    }

    private static byte[] CutAtNul(List<byte> bytes)
    {
        int end = bytes.IndexOf(0);
        return (end < 0 ? bytes : bytes[..end]).ToArray();
    }

    /// <summary>Decoded type of a function or data item, against the local types; false when it has none.</summary>
    public bool TryGetAddressType(ulong ea, out TilType type)
    {
        type = null!;
        if (!TryGetAddressTypeBytes(ea, out byte[] typeString, out byte[] fieldNames) || LocalTypes is not { } til)
            return false;
        type = til.Decode(typeString, fieldNames, default);
        return true;
    }

    /// <summary>Decoded type of a function or data item, or null.</summary>
    public TilType? GetAddressType(ulong ea) => TryGetAddressType(ea, out var type) ? type : null;

    /// <summary>
    /// The type at <paramref name="ea"/> as a one-line declaration named <paramref name="name"/> (default: the
    /// address name), with usercall argument locations; null when the address has no type.
    /// </summary>
    public string? PrintAddressType(ulong ea, string? name = null)
    {
        if (!TryGetAddressType(ea, out var type))
            return null;
        name ??= Names.GetName(ea) ?? "";
        return new TypePrinter(LocalTypes!) { Registers = Registers }.PrintDeclaration(name, type);
    }

    /// <summary>Switch at the indirect jump <paramref name="ea"/> (spec "Switch information", supval 8).</summary>
    public bool TryGetSwitchInfo(ulong ea, out SwitchInfo info)
    {
        info = default;
        if (!Netnodes.GetNode(ea + Info.NetDelta).TryGetSupval(SwitchIndex, out var value))
            return false;
        info = SwitchInfo.Read(value, Netnodes.WordSize);
        return true;
    }
}
