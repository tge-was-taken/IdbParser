# Applies an edit script with the IDA API. One edit per line, "#" starts a comment line:
#   name EA [NAME]      set the name (listed, user); no NAME deletes it
#   cmt EA [TEXT]       regular comment; no TEXT deletes it
#   rcmt EA [TEXT]      repeatable comment
#   pre EA [TEXT]       anterior lines, split at \n; no TEXT deletes them
#   post EA [TEXT]      posterior lines
#   fcmt EA [TEXT]      function comment (EA inside the function)
#   frcmt EA [TEXT]     repeatable function comment
#   mkdir 0 PATH        names folder (IDA only)
#   move EA PATH        move the name at EA into names folder PATH (IDA only)
#   rmdir 0 PATH        delete an empty names folder (IDA only)
#   fadd EA END FLAGS   create a function [EA, END) with FLAGS and no frame
#   fdel EA             delete the function at EA
#   fstart EA START     move the start of the function at EA
#   fend EA END         move the end of the function at EA
#   tadd EA START END   add tail [START, END) to the function at EA
#   tdel EA TAIL        remove the tail at TAIL from the function at EA
#   towner TAIL EA      make the function at EA the owner of the tail at TAIL
#   frame EA FRSIZE FRREGS ARGSIZE  set the frame sizes of the function at EA
#   fflags EA FLAGS     set the function flags
#   segadd EA END PERM BITS NAME CLASS  create the segment [EA, END); BITS 0 keeps the default
#   segdel EA           delete the segment holding EA
#   segstart EA START   move the start of the segment holding EA
#   segend EA END       move the end of the segment holding EA
#   segname EA NAME     rename the segment holding EA
#   segclass EA CLASS   set the class of the segment holding EA
#   segperm EA PERM     set the permissions of the segment holding EA
#   segbits EA BITS     set the addressing mode (0 16, 1 32, 2 64) of the segment holding EA
#   segcolor EA COLOR   set the color of the segment holding EA
#   segalign EA ALIGN   set the alignment code of the segment holding EA
#   segcomb EA COMB     set the combination code of the segment holding EA
#   segsreg EA REG VALUE  set default segment register REG of the segment holding EA
#   code EA             create an instruction at EA
#   data EA SIZE TYPE   make the SIZE bytes at EA data (TYPE byte, word, dword, qword, tbyte, oword, float, double, str)
#   undef EA [COUNT]    make the item at EA (or COUNT bytes) unexplored
#   opnum EA N TYPE     set operand N of the instruction at EA to TYPE (num, hex, dec, oct, bin, chr, flt)
#   opoff EA N BASE     make operand N of the instruction at EA an offset with BASE
#   ltset ORD NAME TYPE [FIELDS [FCMTS]]  local type from serialized hex (- for empty); ORD 0 adds a new one
#   ltdecl ORD DECL     local type parsed from a C declaration (IDA only); ORD 0 adds a new one
#   ltdel ORD           delete local type ORD
#   ltname ORD NAME     rename local type ORD
#   ltalias SRC DST     make ordinal SRC an alias of DST
# EA is hex (ORD too). TEXT is the rest of the line after one space; \n is a newline, \\ a backslash.
# idbdump --edit reads the same format.
import ida_bytes, ida_dirtree, ida_frame, ida_funcs, ida_lines, ida_name, ida_netnode, ida_offset
import ida_segment, ida_typeinf, ida_ua


def unescape(s):
    out = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            out.append("\n" if s[i + 1] == "n" else s[i + 1])
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def parse(path):
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split(" ", 2)
            yield parts[0], int(parts[1], 16), unescape(parts[2]) if len(parts) > 2 else ""


def set_lines(ea, base, text):
    ida_lines.delete_extra_cmts(ea, base)
    if text:
        for i, line in enumerate(text.split("\n")):
            ida_lines.update_extra_cmt(ea, base + i, line)


def name_paths(tree):
    paths = {}

    class Visitor(ida_dirtree.dirtree_visitor_t):
        def visit(self, cursor, entry):
            if not entry.isdir:
                paths[entry.idx] = tree.get_abspath(cursor)
            return 0

    tree.traverse(Visitor())
    return paths


def move_name(ea, folder):
    tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_NAMES)
    old = name_paths(tree).get(ea)
    if old is None:
        return False
    return tree.rename(old, folder.rstrip("/") + "/" + old.rsplit("/", 1)[-1]) == ida_dirtree.DTE_OK


def add_func(ea, end, flags):
    if not ida_funcs.add_func(ea, end):
        return False
    f = ida_funcs.get_func(ea)
    ida_frame.del_frame(f)
    f.flags = flags
    f.frsize = f.frregs = f.argsize = 0
    return ida_funcs.update_func(f)


def set_flags(ea, flags):
    f = ida_funcs.get_func(ea)
    f.flags = flags
    return ida_funcs.update_func(f)


FUNCTION_OPS = {
    "fadd": add_func,
    "fdel": lambda ea: ida_funcs.del_func(ea),
    "fstart": lambda ea, start: ida_funcs.set_func_start(ea, start) == ida_funcs.MOVE_FUNC_OK,
    "fend": lambda ea, end: ida_funcs.set_func_end(ea, end),
    "tadd": lambda ea, start, end: ida_funcs.append_func_tail(ida_funcs.get_func(ea), start, end),
    "tdel": lambda ea, tail: ida_funcs.remove_func_tail(ida_funcs.get_func(ea), tail),
    "towner": lambda tail, ea: ida_funcs.set_tail_owner(ida_funcs.get_fchunk(tail), ea),
    "frame": lambda ea, frsize, frregs, argsize: ida_frame.set_frame_size(ida_funcs.get_func(ea), frsize, frregs, argsize),
    "fflags": set_flags,
}


def set_field(ea, field, value):
    """Assign one segment_t field and write it back, as the segment dialog does."""
    s = ida_segment.getseg(ea)
    if s is None:
        return False
    setattr(s, field, value)
    return ida_segment.update_segm(s)


def seg_add(ea, text):
    args = text.split()
    end, perm, bits = int(args[0], 16), int(args[1], 16), int(args[2], 16)
    name, sclass = args[3], args[4]
    if not ida_segment.add_segm(0, ea, end, name, sclass, 0):
        return False
    s = ida_segment.getseg(ea)
    s.perm = perm
    if bits:
        ida_segment.set_segm_addressing(s, bits)
    return ida_segment.update_segm(s)


SEGMENT_OPS = {
    "segadd": seg_add,
    "segdel": lambda ea, text: ida_segment.del_segm(ea, 0),
    "segstart": lambda ea, text: ida_segment.set_segm_start(ea, int(text.split()[0], 16), 0),
    "segend": lambda ea, text: ida_segment.set_segm_end(ea, int(text.split()[0], 16), 0),
    "segname": lambda ea, text: ida_segment.set_segm_name(ida_segment.getseg(ea), text),
    "segclass": lambda ea, text: ida_segment.set_segm_class(ida_segment.getseg(ea), text),
    "segperm": lambda ea, text: set_field(ea, "perm", int(text, 16)),
    "segbits": lambda ea, text: ida_segment.set_segm_addressing(ida_segment.getseg(ea), int(text, 16)),
    "segcolor": lambda ea, text: set_field(ea, "color", int(text, 16)),
    "segalign": lambda ea, text: set_field(ea, "align", int(text, 16)),
    "segcomb": lambda ea, text: set_field(ea, "comb", int(text, 16)),
    "segsreg": lambda ea, text: ida_segment.set_defsr(ida_segment.getseg(ea), int(text.split()[0], 16), int(text.split()[1], 16)),
}

DATA_TYPES = {
    "byte": ida_bytes.byte_flag,
    "word": ida_bytes.word_flag,
    "dword": ida_bytes.dword_flag,
    "qword": ida_bytes.qword_flag,
    "oword": ida_bytes.oword_flag,
    "tbyte": ida_bytes.tbyte_flag,
    "float": ida_bytes.float_flag,
    "double": ida_bytes.double_flag,
    "str": ida_bytes.strlit_flag,
}

OPERAND_TYPES = {
    "num": ida_bytes.op_num,
    "hex": ida_bytes.op_hex,
    "dec": ida_bytes.op_dec,
    "oct": ida_bytes.op_oct,
    "bin": ida_bytes.op_bin,
    "chr": ida_bytes.op_chr,
    "flt": ida_bytes.op_flt,
}


def flag_data(ea, text):
    args = text.split()
    size = int(args[0], 16)
    kind = DATA_TYPES[args[1] if len(args) > 1 else "byte"]
    return ida_bytes.create_data(ea, kind(), size, ida_netnode.BADNODE)


FLAG_OPS = {
    "code": lambda ea, text: ida_ua.create_insn(ea) != 0,
    "data": flag_data,
    "undef": lambda ea, text: ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, int(text, 16) if text else 1),
    "opnum": lambda ea, text: OPERAND_TYPES[text.split()[1]](ea, int(text.split()[0], 16)),
    "opoff": lambda ea, text: ida_offset.op_plain_offset(ea, int(text.split()[0], 16), int(text.split()[1], 16)),
}


def unhex(text):
    return b"" if text == "-" else bytes.fromhex(text)


def save_type(ordinal, name, tif):
    til = ida_typeinf.get_idati()
    if ordinal == 0:
        return tif.set_named_type(til, name, 0) == ida_typeinf.TERR_OK
    return tif.set_numbered_type(til, ordinal, ida_typeinf.NTF_REPLACE, name) == ida_typeinf.TERR_OK


def type_set(ordinal, text):
    args = text.split()
    tif = ida_typeinf.tinfo_t()
    parts = [unhex(a) for a in args[1:4]] + [b""] * (4 - len(args))
    if not tif.deserialize(ida_typeinf.get_idati(), parts[0], parts[1] or None, parts[2] or None):
        return False
    return save_type(ordinal, args[0], tif)


def type_decl(ordinal, text):
    tif = ida_typeinf.tinfo_t()
    name = ida_typeinf.parse_decl(tif, ida_typeinf.get_idati(), text, ida_typeinf.PT_SIL)
    return name is not None and save_type(ordinal, name, tif)


def type_rename(ordinal, text):
    tif = ida_typeinf.tinfo_t()
    return tif.get_numbered_type(ida_typeinf.get_idati(), ordinal) and tif.rename_type(text) == ida_typeinf.TERR_OK


TYPE_OPS = {
    "ltset": type_set,
    "ltdecl": type_decl,
    "ltdel": lambda o, text: ida_typeinf.del_numbered_type(ida_typeinf.get_idati(), o),
    "ltname": type_rename,
    "ltalias": lambda o, text: ida_typeinf.set_type_alias(ida_typeinf.get_idati(), o, int(text, 16)),
}


def apply(path):
    log = []
    for op, ea, text in parse(path):
        if op == "name":
            ok = ida_name.set_name(ea, text, ida_name.SN_NOCHECK | ida_name.SN_NOWARN)
        elif op in ("cmt", "rcmt"):
            ok = ida_bytes.set_cmt(ea, text, op == "rcmt")
        elif op in ("pre", "post"):
            set_lines(ea, ida_lines.E_PREV if op == "pre" else ida_lines.E_NEXT, text)
            ok = True
        elif op in ("fcmt", "frcmt"):
            ok = ida_funcs.set_func_cmt(ida_funcs.get_func(ea), text, op == "frcmt")
        elif op == "mkdir":
            ok = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_NAMES).mkdir(text) == ida_dirtree.DTE_OK
        elif op == "rmdir":
            ok = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_NAMES).rmdir(text) == ida_dirtree.DTE_OK
        elif op == "move":
            ok = move_name(ea, text)
        elif op in FUNCTION_OPS:
            ok = FUNCTION_OPS[op](ea, *[int(a, 16) for a in text.split()])
        elif op in SEGMENT_OPS:
            ok = SEGMENT_OPS[op](ea, text)
        elif op in FLAG_OPS:
            ok = FLAG_OPS[op](ea, text)
        elif op in TYPE_OPS:
            ok = TYPE_OPS[op](ea, text)
        else:
            raise ValueError("unknown edit " + op)
        log.append("%s %X %s" % (op, ea, ok))
    return log
