# idbparser for Python

Reads, edits and writes IDA Pro databases (`.idb`, `.i64`) without IDA, through the IdbParser
native library (bundled in the wheel). cffi ABI mode, Python 3.9+.

```python
import idbparser

with idbparser.open("notepad.exe.i64") as db:
    print(db.info.processor, len(db.names))
    for function in db.functions:
        print(hex(function.start), function.name)
    db.names[0x140001000] = "renamed"
    db.comments.set(0x140001000, "edited from Python")
    db.write("copy.i64")
```

Collections: `db.segments`, `db.functions`, `db.names`, `db.comments`, `db.items`, `db.types`
(local types), `db.netnodes`, `db.btree` (raw ID0). Iteration uses native cursors; records are
frozen dataclasses. Errors raise `IdbError` subclasses. `db.save()` writes the edits over the open
file and reopens it.

Build and test (Linux x64):

```sh
./build.sh                      # wheel in dist/
pip install dist/idbparser-*.whl pytest
pytest                          # compares against idbdump; set IDBDUMP, samples are skipped when missing
```
