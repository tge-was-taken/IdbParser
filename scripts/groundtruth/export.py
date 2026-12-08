# Exports what IDA reports about the open database as JSON, for comparison with idbparser.
# Run: idat -A -a -S"export.py <out_dir> [edits]" <copy of database>. Exits without saving.
# With an edit script (edits.py format) the edits are applied first; with a third argument the
# edited database is saved there.
# Autoanalysis stays off so upgraded databases are exported as stored, not reanalysed.
# "cmt"/"rcmt" include comments IDA generates; "scmt"/"srcmt" are the stored ones.
import json
import os
import zlib

import ida_bytes
import ida_dirtree
import ida_entry
import ida_funcs
import ida_ida
import ida_idaapi
import ida_lines
import ida_nalt
import ida_name
import ida_netnode
import ida_pro
import ida_segment
import ida_typeinf
import idautils
import idc
import ida_loader
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import edits

BADADDR = ida_idaapi.BADADDR


def write(out_dir, name, data):
    with open(os.path.join(out_dir, name + ".json"), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=0, ensure_ascii=False)


def hexs(b):
    return b.hex() if b else None


def export_info():
    root = ida_netnode.netnode("Root Node")
    return {
        "procname": ida_ida.inf_get_procname(),
        "is64": ida_ida.inf_is_64bit(),
        "is32": ida_ida.inf_is_32bit_exactly(),
        "app_bitness": ida_ida.inf_get_app_bitness(),
        "imagebase": ida_nalt.get_imagebase(),
        "input_size": ida_nalt.retrieve_input_file_size(),
        "input_crc32": ida_nalt.retrieve_input_file_crc32(),
        "input_md5": hexs(ida_nalt.retrieve_input_file_md5()),
        "input_sha256": hexs(ida_nalt.retrieve_input_file_sha256()),
        "input_path": ida_nalt.get_input_file_path(),
        "root_filename": ida_nalt.get_root_filename(),
        "file_type_name": ida_loader_name(),
        "ida_version_string": root.supstr(1303),
        "min_ea": ida_ida.inf_get_min_ea(),
        "max_ea": ida_ida.inf_get_max_ea(),
        "start_ea": ida_ida.inf_get_start_ea(),
        "main": ida_ida.inf_get_main(),
    }


def ida_loader_name():
    import ida_loader
    return ida_loader.get_file_type_name()


def export_segments():
    out = []
    for i in range(ida_segment.get_segm_qty()):
        s = ida_segment.getnseg(i)
        out.append({
            "start": s.start_ea, "end": s.end_ea,
            "name": ida_segment.get_segm_name(s), "name_id": s.name,
            "class": ida_segment.get_segm_class(s),
            "perm": s.perm, "bitness": s.bitness, "type": s.type,
            "align": s.align, "comb": s.comb, "flags": s.flags,
            "sel": s.sel, "orgbase": s.orgbase, "color": s.color,
        })
    return out


def export_functions():
    out = []
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        tails = []
        it = ida_funcs.func_tail_iterator_t(f)
        ok = it.first()
        while ok:
            c = it.chunk()
            if c.start_ea != f.start_ea:
                tails.append([c.start_ea, c.end_ea])
            ok = it.next()
        out.append({
            "start": f.start_ea, "end": f.end_ea, "flags": f.flags,
            "name": ida_funcs.get_func_name(f.start_ea),
            "frsize": f.frsize, "frregs": f.frregs, "argsize": f.argsize,
            "frame": f.frame, "tails": sorted(tails),
            "cmt": ida_funcs.get_func_cmt(f, False),
            "rcmt": ida_funcs.get_func_cmt(f, True),
        })
    return out


def export_names():
    return [[ea, name] for ea, name in idautils.Names()]


def export_tree(kind):
    """Paths in a folder tree (IDA 7.5+): names, functions or local types."""
    tree = ida_dirtree.get_std_dirtree(kind)
    out = []

    class Visitor(ida_dirtree.dirtree_visitor_t):
        def visit(self, cursor, entry):
            out.append(tree.get_abspath(cursor))
            return 0

    if tree:
        tree.traverse(Visitor())
    return sorted(out)


def extra_lines(ea, base):
    lines = []
    for i in range(1000):
        s = ida_lines.get_extra_cmt(ea, base + i)
        if s is None or s == -1:
            break
        lines.append(s)
    return lines


def export_comments_and_flags():
    comments = []
    flags = []
    crcs = []
    for i in range(ida_segment.get_segm_qty()):
        s = ida_segment.getnseg(i)
        buf = bytearray()
        ea = s.start_ea
        n = 0
        while ea < s.end_ea:
            f = ida_bytes.get_full_flags(ea)
            low = f & 0xFFFFFFFF
            buf += low.to_bytes(4, "little")
            if n < 512 or n % 61 == 0:
                flags.append([ea, low])
            if f & (ida_bytes.FF_COMM | ida_bytes.FF_LINE):
                c = ida_bytes.get_cmt(ea, False)
                r = ida_bytes.get_cmt(ea, True)
                pre = extra_lines(ea, ida_lines.E_PREV)
                post = extra_lines(ea, ida_lines.E_NEXT)
                node = ida_netnode.netnode(ida_nalt.ea2node(ea))
                sc = node.supstr(0)
                sr = node.supstr(1)
                if c or r or sc or sr or pre or post:
                    comments.append({"ea": ea, "cmt": c, "rcmt": r, "scmt": sc, "srcmt": sr,
                                     "pre": pre, "post": post})
            ea += 1
            n += 1
        crcs.append({"start": s.start_ea, "end": s.end_ea, "crc32": zlib.crc32(bytes(buf))})
    return comments, {"samples": flags, "segments": crcs}


def export_entries():
    out = []
    for i in range(ida_entry.get_entry_qty()):
        o = ida_entry.get_entry_ordinal(i)
        out.append({"ordinal": o, "ea": ida_entry.get_entry(o),
                    "name": ida_entry.get_entry_name(o),
                    "forwarder": ida_entry.get_entry_forwarder(o)})
    return out


def export_imports():
    out = []
    for i in range(ida_nalt.get_import_module_qty()):
        mod = ida_nalt.get_import_module_name(i)
        items = []

        def cb(ea, name, ordinal):
            items.append([ea, name, ordinal])
            return True

        ida_nalt.enum_import_names(i, cb)
        out.append({"module": mod, "items": items})
    return out


def type_record(til, name, tif, raw):
    rec = {"name": name}
    if raw:
        rec["type"] = hexs(raw[0])
        rec["fields"] = hexs(raw[1])
        rec["sclass"] = raw[4] if len(raw) > 4 else None
    if tif is not None:
        rec["decl"] = tif._print(name, ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_DEF | ida_typeinf.PRTYPE_SEMI)
        rec["str"] = str(tif)
        rec["size"] = tif.get_size()
    return rec


def export_local_types():
    til = ida_typeinf.get_idati()
    out = []
    for o in range(1, ida_typeinf.get_ordinal_limit(til)):
        name = ida_typeinf.get_numbered_type_name(til, o)
        tif = ida_typeinf.tinfo_t()
        ok = tif.get_numbered_type(til, o)
        raw = ida_typeinf.get_numbered_type(til, o)
        rec = type_record(til, name or "", tif if ok else None, raw)
        rec["ordinal"] = o
        if name:
            rec["named_ordinal"] = ida_typeinf.get_type_ordinal(til, name)
        out.append(rec)
    return out


def main():
    out_dir = idc.ARGV[1]
    os.makedirs(out_dir, exist_ok=True)
    if len(idc.ARGV) > 2:
        write(out_dir, "edits", edits.apply(idc.ARGV[2]))
        if len(idc.ARGV) > 3:
            ida_loader.save_database(idc.ARGV[3], 0)
    write(out_dir, "info", export_info())
    write(out_dir, "segments", export_segments())
    write(out_dir, "functions", export_functions())
    write(out_dir, "names", export_names())
    write(out_dir, "nametree", export_tree(ida_dirtree.DIRTREE_NAMES))
    write(out_dir, "functree", export_tree(ida_dirtree.DIRTREE_FUNCS))
    write(out_dir, "typetree", export_tree(ida_dirtree.DIRTREE_LOCAL_TYPES))
    comments, flags = export_comments_and_flags()
    write(out_dir, "comments", comments)
    write(out_dir, "flags", flags)
    write(out_dir, "entries", export_entries())
    write(out_dir, "imports", export_imports())
    write(out_dir, "types", export_local_types())


try:
    main()
except Exception:
    import traceback
    with open(os.path.join(idc.ARGV[1], "error.txt"), "w") as f:
        traceback.print_exc(file=f)
ida_pro.qexit(0)
