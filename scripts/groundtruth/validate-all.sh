#!/bin/sh
# Runs validate.sh over the writer sample set (v6 and v910) and prints one line per variant.
work=${IDBPARSER_WORK:?set IDBPARSER_WORK to the work folder}
v=$(dirname "$(readlink -f "$0")")/validate.sh
k=$work/refs/idb-rs/resources/idbs/kernel32
status=0
check() { "$v" "$@" || status=1; }
for s in "$work/samples/np_u.exe.i64 np_u zstd" "$work/samples/np_z.exe.i64 np_z none" \
    "$work/samples/ctdata.o.i64 ctdata zstd" "$work/samples/m507dll.elf_20260914214343.i64 m507dll zstd" \
    "$work/samples/Devil4.v910z.i64 Devil4z none" "$work/samples/Devil4.elf.i64 Devil4 zlib" \
    "$k/kernel32-v6.5.i64 kernel32-v6.5 none"; do
    set -- $s
    check "$1" "$2" orig
    check "$1" "$2" copy
    check "$1" "$2" reencode --reencode
    check "$1" "$2" rebuild --rebuild-id0
    check "$1" "$2" "$3" --compress "$3" --rebuild-id0
done
exit $status
