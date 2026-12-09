using System.Runtime.InteropServices;

namespace IdbParser.Native;

/// <summary>Types and switch info stored at addresses.</summary>
internal static unsafe partial class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "idb_print_address_type")]
    public static Status PrintAddressType(nint db, ulong ea, byte** declaration)
    {
        try
        {
            return Utf8.Return(Handles.Get<NativeDatabase>(db).File.PrintAddressType(ea), declaration);
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_address_type_bytes")]
    public static Status GetAddressTypeBytes(nint db, ulong ea, byte** typeString, nuint* typeStringLength, byte** fieldNames, nuint* fieldNamesLength)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(typeString);
            ArgumentNullException.ThrowIfNull(typeStringLength);
            ArgumentNullException.ThrowIfNull(fieldNames);
            ArgumentNullException.ThrowIfNull(fieldNamesLength);
            *typeString = null;
            *typeStringLength = 0;
            *fieldNames = null;
            *fieldNamesLength = 0;
            if (!Handles.Get<NativeDatabase>(db).File.TryGetAddressTypeBytes(ea, out byte[] type, out byte[] names))
                return Status.NotFound;
            *typeString = Utf8.Allocate(type);
            *typeStringLength = (nuint)type.Length;
            *fieldNames = Utf8.Allocate(names);
            *fieldNamesLength = (nuint)names.Length;
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_switch_info")]
    public static Status GetSwitchInfo(nint db, ulong ea, SwitchRecord* info)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(info);
            if (!Handles.Get<NativeDatabase>(db).File.TryGetSwitchInfo(ea, out var s))
                return Status.NotFound;
            *info = new SwitchRecord
            {
                JumpTable = s.JumpTable,
                Values = s.Values,
                DefaultJump = s.DefaultJump,
                StartAddress = s.StartAddress,
                IndirectLowCase = s.IndirectLowCase,
                ElementBase = s.ElementBase,
                Custom = s.Custom,
                ExpressionAddress = s.ExpressionAddress,
                Flags = (uint)s.Flags,
                CaseCount = s.CaseCount,
                JumpCaseCount = s.JumpCaseCount,
                Register = s.Register,
                Version = s.Version,
                MarkCount = (uint)s.Marks.Length,
                ElementSize = s.ElementSize,
                ValueElementSize = s.ValueElementSize,
                Shift = s.Shift,
                RegisterDataType = s.RegisterDataType,
            };
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "idb_get_switch_marks")]
    public static Status GetSwitchMarks(nint db, ulong ea, ulong* marks, nuint capacity, nuint* count)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(count);
            if (marks is null && capacity != 0)
                throw new ArgumentNullException(nameof(marks));
            if (!Handles.Get<NativeDatabase>(db).File.TryGetSwitchInfo(ea, out var s))
                return Status.NotFound;
            *count = (nuint)s.Marks.Length;
            for (int i = 0; i < s.Marks.Length && (nuint)i < capacity; i++)
                marks[i] = s.Marks[i];
            return Status.Ok;
        }
        catch (Exception e)
        {
            return Errors.Fail(e);
        }
    }
}
