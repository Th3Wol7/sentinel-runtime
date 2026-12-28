"""sentinel-mcp: expose Sentinel Runtime's analysis over the Model Context Protocol.

MCP is a vendor-neutral standard, so any MCP-capable client (desktop assistants,
coding agents, IDE tooling) can call these tools over stdio and get the same
answers as the dashboard and CLI.

    sentinel-mcp            # serve on stdio

The tools shell out to the existing CLIs (`sentinel-orchestrate`,
`sentinel-report`), so behaviour stays identical to everything else.
"""
# No `from __future__ import annotations`: some MCP SDK builds introspect tool
# annotations as live classes, and stringized annotations break that.
import subprocess

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("sentinel-runtime")


def build_orchestrate_cmd(source=None, snapshot=None, core=None, core_python=None, inventory=None):
    """Argument list for `sentinel-orchestrate --json`. Pure, so it is unit-tested."""
    cmd = ["sentinel-orchestrate", "--json"]
    if inventory:
        cmd += ["--inventory", inventory]
    if source:
        cmd += ["--source", source]
    if snapshot:
        cmd += ["--snapshot", snapshot]
    if core:
        cmd += ["--core", core]
    if core_python:
        cmd += ["--core-python", core_python]
    return cmd


def _run(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip() or f"{cmd[0]} failed")
    return proc.stdout


# Plain `str` params (not `str | None`) so tool introspection works across MCP
# SDK versions; empty strings mean "not provided" and the builder skips them.
@mcp.tool()
def analyze_runtime_risk(source: str = "", snapshot: str = "",
                         core: str = "", core_python: str = "", inventory: str = "") -> str:
    """Rank a workload's vulnerabilities by runtime risk — what loaded, what is
    and what paths were identified. Supply inventory for bare module lists and cores.

    Provide at least one of: ``source`` (app tree for reachability analysis),
    ``snapshot`` (JSON file listing the target's loaded modules), or ``core``
    (ELF core dump; add ``core_python`` for CPython sys.modules recovery).
    Returns the findings as JSON.
    """
    return _run(build_orchestrate_cmd(source, snapshot, core, core_python, inventory))


@mcp.tool()
def generate_report(findings_path: str, kind: str = "executive", fmt: str = "md") -> str:
    """Render a findings JSON file (from analyze_runtime_risk) as a report.

    ``kind``: executive | technical | incident. ``fmt``: md | html | csv.
    Returns the rendered report text.
    """
    return _run(["sentinel-report", "-i", findings_path, "--type", kind, "--format", fmt])


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
