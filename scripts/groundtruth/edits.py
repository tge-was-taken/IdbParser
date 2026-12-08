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
# EA is hex. TEXT is the rest of the line after one space; \n is a newline, \\ a backslash.
# idbdump --edit reads the same format.
import ida_bytes, ida_dirtree, ida_funcs, ida_lines, ida_name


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
        else:
            raise ValueError("unknown edit " + op)
        log.append("%s %X %s" % (op, ea, ok))
    return log
