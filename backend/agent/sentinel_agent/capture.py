"""Cooperative workload snapshot. Call from the application after initialization."""
import sys


def snapshot(workload=None):
    if any(name in sys.modules for name in ("sentinel_agent.cli", "sentinel_agent.fleet", "sentinel_control.server",
                                             "sentinel_orchestrator.cli")):
        raise ValueError("Collector processes are not workload targets")
    executed = []
    if workload is not None:
        from sentinel_reach.trace import run_callable
        executed = sorted(run_callable(workload))
    modules = sorted(sys.modules)
    import os
    import socket
    from datetime import datetime, timezone
    from pathlib import Path
    from . import hostcontext, recover

    acquired = datetime.now(timezone.utc).isoformat()
    inventory = recover.installed_distributions()
    names = {}
    for module, distributions in recover._packages_to_distributions().items():
        if len(distributions) == 1:
            names.setdefault(distributions[0], []).append(module)
    return {"executed": executed, "context": hostcontext.collect(), "target": {"system": socket.gethostname(), "process": Path(sys.argv[0]).name or "python",
                       "pid": os.getpid()}, "acquired_at": acquired, "inventory": True,
            "distributions": sorted(inventory), "versions": inventory,
            "imports_by_distribution": {k: sorted(v) for k, v in names.items()},
            "python_top_level": sorted(recover.loaded_top_level(modules))}
