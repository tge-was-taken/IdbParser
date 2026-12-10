# idat -A -S"print_types.py <names> <out> [header]" <db>: prints the named types as IDA declares
# them, one per line; with a header, IDA parses it into the database first. Saves nothing.
import ida_auto, ida_pro, ida_typeinf, idc

names_path, out_path = idc.ARGV[1], idc.ARGV[2]
header = idc.ARGV[3] if len(idc.ARGV) > 3 else None
ida_auto.auto_wait()
flags = ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_DEF | ida_typeinf.PRTYPE_SEMI
with open(out_path, "w", encoding="utf-8") as out:
    if header:
        out.write("parse errors: %d\n" % idc.parse_decls(header, idc.PT_FILE))
    for name in open(names_path, encoding="utf-8").read().split():
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(None, name):
            out.write("%s: missing\n" % name)
            continue
        out.write("%s size=%d: %s\n" % (name, tif.get_size(), ida_typeinf.print_tinfo("", 0, 0, flags, tif, name, "")))
ida_pro.qexit(0)
