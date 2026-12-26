"""Sourced inside gdb against a CPython core dump. Walks the interpreter's
module table and prints the loaded module names.

Reads only memory + debug symbols (no function calls), so it works on a dead
core, not just a live process. Uses CPython's own `libpython.py` (shipped with
python3-dbg) to decode PyObjects, so struct layouts are correct for this build.

Output: one line `SENTINEL_MODULES=<json list>` on success, or
`SENTINEL_ERROR=<message>` on failure — the wrapper parses these markers.
"""
import json
import sys

import gdb


def _load_libpython():
    """Return the libpython namespace (PyObjectPtr etc.).

    Some distros ship an importable `libpython` module; Debian/Ubuntu instead
    embed the whole thing in the `*-gdb.py` auto-load script, so we exec that
    file by path. Its trailing pretty-printer registration may fail outside
    real auto-load — ignored, the classes are already defined by then.
    """
    try:
        import libpython
        return vars(libpython)
    except ImportError:
        pass
    import glob

    candidates = glob.glob("/usr/share/gdb/auto-load/**/libpython*-gdb.py", recursive=True)
    if not candidates:
        raise RuntimeError("no libpython gdb helper found (install python3-dbg)")
    candidates.sort(key=lambda p: ("d.so" not in p, p))  # prefer the debug-build helper
    path = candidates[0]
    ns = {"__name__": "sentinel_libpython", "__file__": path}
    try:
        exec(compile(open(path).read(), path, "exec"), ns)
    except Exception:
        pass
    return ns


def main():
    lp = _load_libpython()
    PyObjectPtr = lp["PyObjectPtr"]

    runtime = gdb.lookup_global_symbol("_PyRuntime")
    if runtime is None:
        raise RuntimeError("_PyRuntime not found — missing debug symbols (install python3-dbg)")

    interp = runtime.value()["interpreters"]["head"]
    names = set()
    while int(interp) != 0:
        # <=3.10: interp.modules; >=3.11: moved into interp.imports.modules
        try:
            modules_ptr = interp["modules"]
        except gdb.error:
            modules_ptr = interp["imports"]["modules"]
        modules = PyObjectPtr.from_pyobject_ptr(modules_ptr)
        for key, _value in modules.iteritems():
            top = str(key.proxyval(set())).split(".", 1)[0]
            if top:
                names.add(top)
        interp = interp["next"]
    print("SENTINEL_MODULES=" + json.dumps(sorted(names)))


try:
    main()
except Exception as exc:  # gdb swallows tracebacks; surface a parseable line
    print("SENTINEL_ERROR=" + repr(exc))
