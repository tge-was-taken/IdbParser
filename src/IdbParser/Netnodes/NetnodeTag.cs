namespace IdbParser.Netnodes;

/// <summary>Tag byte after the node id in a netnode key. Other byte values are valid kernel tags.</summary>
public enum NetnodeTag : byte
{
    Alt = (byte)'A',
    Sup = (byte)'S',
    Hash = (byte)'H',
    Value = (byte)'V',
    Name = (byte)'N',
    CodeXrefFrom = (byte)'X',
    CodeXrefTo = (byte)'x',
    DataXrefFrom = (byte)'D',
    DataXrefTo = (byte)'d',
}
