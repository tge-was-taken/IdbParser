# Exports the types and symbols of a standalone .til file as JSON, as IDA loads it.
# Run: idat -A -a -S"export_til.py <out_dir> <til path>" <copy of any database>. Exits without saving.
import json
import os

import ida_ida
import ida_pro
import ida_typeinf
import idc

PRINT_FLAGS = ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_DEF | ida_typeinf.PRTYPE_SEMI


def hexs(b):
    return b.hex() if b else None


def named(til, flags):
    name = ida_typeinf.first_named_type(til, flags | ida_typeinf.NTF_NOBASE)
    while name:
        yield name
        name = ida_typeinf.next_named_type(til, name, flags | ida_typeinf.NTF_NOBASE)


def record(til, name, flags):
    rec = {"name": name}
    raw = ida_typeinf.get_named_type(til, name, flags | ida_typeinf.NTF_NOBASE)
    if raw:
        rec["type"] = hexs(raw[1])
        rec["fields"] = hexs(raw[2])
        rec["sclass"] = raw[5]
        # Types are printed as the named type (as for local types in export.py); symbols from
        # their type string, so a typedef symbol prints the definition it refers to.
        tif = ida_typeinf.tinfo_t()
        ok = tif.get_named_type(til, name) if flags & ida_typeinf.NTF_TYPE else tif.deserialize(til, raw[1], raw[2])
        if ok:
            rec["decl"] = tif._print(name, PRINT_FLAGS)
            rec["size"] = tif.get_size()
    if flags & ida_typeinf.NTF_TYPE:
        rec["ordinal"] = ida_typeinf.get_type_ordinal(til, name)
    return rec


def main():
    out_dir, path = idc.ARGV[1], idc.ARGV[2]
    os.makedirs(out_dir, exist_ok=True)
    til = ida_typeinf.load_til(path)
    if til is None:
        raise RuntimeError("load_til failed for " + path)
    info = {
        "name": til.name, "desc": til.desc, "nbases": til.nbases,
        "bases": [til.base(i).name for i in range(til.nbases)],
        "flags": til.flags, "ordinal_limit": ida_typeinf.get_ordinal_limit(til),
        # Sizes and prints below depend on the host database's compiler settings.
        "host_bitness": ida_ida.inf_get_app_bitness(),
        "host_cc_id": ida_ida.inf_get_cc_id(), "host_cc_cm": ida_ida.inf_get_cc_cm(),
    }
    types = [record(til, n, ida_typeinf.NTF_TYPE) for n in named(til, ida_typeinf.NTF_TYPE)]
    symbols = [record(til, n, ida_typeinf.NTF_SYMM) for n in named(til, ida_typeinf.NTF_SYMM)]
    for name, data in (("til", info), ("types", types), ("symbols", symbols)):
        with open(os.path.join(out_dir, name + ".json"), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=0, ensure_ascii=False)


try:
    main()
except Exception:
    import traceback
    with open(os.path.join(idc.ARGV[1], "error.txt"), "w") as f:
        traceback.print_exc(file=f)
ida_pro.qexit(0)
