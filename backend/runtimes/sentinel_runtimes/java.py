"""Recover Java dependencies from a running JVM: the classpath (from the process
command line) plus any JAR files mapped into memory. JAR filenames usually carry
the version (e.g. guava-31.1-jre.jar)."""
from __future__ import annotations

import re

_VERSIONED = re.compile(r"^(?P<name>.+?)-(?P<version>\d[\w.\-+]*)\.jar$")


def _jar_info(path: str) -> dict:
    base = path.rsplit("/", 1)[-1]
    m = _VERSIONED.match(base)
    if m:
        return {"name": m["name"], "version": m["version"], "path": path, "ecosystem": "Java"}
    name = base[:-4] if base.endswith(".jar") else base
    return {"name": name, "version": "", "path": path, "ecosystem": "Java"}


def classpath_jars(cmdline: list[str]) -> list[str]:
    """Extract .jar entries from a JVM argv (split /proc/<pid>/cmdline on NUL)."""
    jars: list[str] = []
    i = 0
    while i < len(cmdline):
        a = cmdline[i]
        if a in ("-cp", "-classpath", "--class-path") and i + 1 < len(cmdline):
            jars += cmdline[i + 1].split(":")
            i += 2
            continue
        for flag in ("-cp=", "-classpath=", "--class-path="):
            if a.startswith(flag):
                jars += a[len(flag):].split(":")
        if a == "-jar" and i + 1 < len(cmdline):
            jars.append(cmdline[i + 1])
        i += 1
    return [j for j in jars if j.endswith(".jar")]


def jars_from_maps(paths: list[str]) -> list[str]:
    return sorted({p for p in paths if p.endswith(".jar")})


def recover(cmdline: list[str] | None = None, maps_paths: list[str] | None = None) -> list[dict]:
    seen = dict.fromkeys(classpath_jars(cmdline or []) + jars_from_maps(maps_paths or []))
    return [_jar_info(p) for p in seen]
