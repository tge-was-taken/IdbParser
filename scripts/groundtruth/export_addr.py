# Exports per-address types (with argument locations) and switch info with the IDA API.
# Arguments: OUTDIR [DECLS SAVED]. DECLS has one "EA<TAB>declaration" per line, applied with
# apply_cdecl before the export; the database is then saved to SAVED.
# Writes regs.txt (processor register names by number), types.tsv and switches.tsv.
import sys
import traceback

import ida_auto
import ida_bytes
import ida_funcs
import ida_idp
import ida_loader
import ida_nalt
import ida_pro
import ida_typeinf
import idautils
import idc


def location(loc):
    t = loc.atype()
    if t == ida_typeinf.ALOC_REG1:
        return "reg1:%d:%d" % (loc.reg1(), loc.regoff())
    if t == ida_typeinf.ALOC_REG2:
        return "reg2:%d:%d" % (loc.reg1(), loc.reg2())
    if t == ida_typeinf.ALOC_STACK:
        return "stack:%d" % loc.stkoff()
    if t == ida_typeinf.ALOC_STATIC:
        return "static:%x" % loc.get_ea()
    if t == ida_typeinf.ALOC_RREL:
        r = loc.get_rrel()
        return "rrel:%d:%d" % (r.reg, r.off)
    if t == ida_typeinf.ALOC_DIST:
        parts = []
        for p in loc.scattered():
            parts.append("%s+%d.%d" % (location(p), p.off, p.size))
        return "dist[" + ",".join(parts) + "]"
    return "type%d" % t


def export_types(out):
    seen = set()
    eas = list(idautils.Functions()) + [ea for ea, _ in idautils.Names()]
    for ea in sorted(set(eas)):
        tif = ida_typeinf.tinfo_t()
        if not ida_nalt.get_tinfo(tif, ea):
            continue
        text = ida_typeinf.print_tinfo("", 0, 0, ida_typeinf.PRTYPE_1LINE, tif, idc.get_name(ea) or "f", "")
        locs = ""
        if tif.is_func():
            fi = ida_typeinf.func_type_data_t()
            if tif.get_func_details(fi) and ida_typeinf.is_user_cc(tif.get_cc()):
                locs = ";".join([location(fi.retloc)] + [location(a.argloc) for a in fi])
        out.write("%x\t%s\t%s\n" % (ea, text, locs))


def export_switches(out):
    si = ida_nalt.switch_info_t()
    for f in idautils.Functions():
        for ea in idautils.FuncItems(f):
            found = ida_nalt.get_switch_info(si, ea)
            if found is None or (isinstance(found, int) and found <= 0):
                continue
            marks = ",".join("%x" % m for m in si.marks)
            out.write("%x\t%x\t%d\t%x\t%x\t%x\t%x\t%d\t%d\t%x\t%d\t%d\t%x\t%d\t%x\t%s\t%d\t%d\n" % (
                ea, si.flags, si.ncases, si.jumps, si.values, si.defjump & 0xFFFFFFFFFFFFFFFF,
                si.startea & 0xFFFFFFFFFFFFFFFF, si.jcases, si.ind_lowcase, si.elbase, si.regnum,
                si.regdtype, si.custom, si.get_version(), si.expr_ea & 0xFFFFFFFFFFFFFFFF, marks,
                si.get_jtable_element_size(), si.get_shift()))


def main():
    outdir = idc.ARGV[1]
    ida_auto.auto_wait()
    if len(idc.ARGV) > 3:
        failed = open(outdir + "/apply.txt", "w", encoding="utf-8")
        for line in open(idc.ARGV[2], encoding="utf-8"):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            ea, decl = line.split("\t", 1)
            ea = int(ea, 16)
            if ida_funcs.get_func(ea) is None:
                ida_funcs.add_func(ea)
            failed.write("# %x\n" % ea)
            failed.flush()
            if decl.startswith("py:"):
                try:
                    exec(decl[3:], {"ea": ea, "ida_typeinf": ida_typeinf})
                except Exception as e:
                    failed.write("%x\t%s\t%s\n" % (ea, decl, e))
                continue
            if not ida_typeinf.apply_cdecl(None, ea, decl, ida_typeinf.TINFO_DEFINITE):
                failed.write("%x\t%s\n" % (ea, decl))
        failed.close()
    with open(outdir + "/regs.txt", "w", encoding="utf-8") as out:
        for i, name in enumerate(ida_idp.ph_get_regnames()):
            out.write("%d\t%s\n" % (i, name))
    with open(outdir + "/types.tsv", "w", encoding="utf-8") as out:
        export_types(out)
    with open(outdir + "/switches.tsv", "w", encoding="utf-8") as out:
        export_switches(out)
    if len(idc.ARGV) > 3:
        ida_loader.save_database(idc.ARGV[3], 0)


try:
    main()
except Exception:
    with open(idc.ARGV[1] + "/error.txt", "w") as f:
        f.write(traceback.format_exc())
ida_pro.qexit(0)
