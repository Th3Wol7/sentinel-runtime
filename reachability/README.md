# reachability — Function Reachability Engine (Python)

Turns *"library X is vulnerable"* into *"is the vulnerable **function** actually
reachable from your code?"* — the question that kills the false positive where a
package is loaded but its vulnerable function is never called.

Builds a static call graph from Python source (stdlib `ast`), then BFS from
entrypoints to a target symbol.

## Use

```bash
pip install -e ".[dev]"

sentinel-reach ./app --target yaml.load --target pickle.loads
sentinel-reach ./app                        # list every reachable library call
sentinel-reach ./app --entry app.main.run   # restrict roots to one entrypoint
sentinel-reach ./app --target yaml.load --json
```

Point it at your app. If the vulnerable function is only reached *through* a
third-party library, add that library's source too (e.g. your venv's
`site-packages`).

Output per target: `reachable` (bool) and `via` — the call path from an
entrypoint to the symbol, as evidence.

## Where it fits

The runtime pipeline is: **loaded?** (agent / memory-parser) → **called /
reachable?** (this) → **internet-facing? privileged? current process?** (host
context) → **runtime risk score**. This engine owns the hard code-reachability
gates. A loaded, vulnerable, *reachable* function is a real exposure; a loaded
but unreachable one is noise — feed `reachable` into the agent's `risk_score`
as the orchestrator lands.

## Tests

```bash
pytest -q   # 5 tests: reachable vuln, dead-code vuln, local-chain, entry pruning, matching
```

## Known limits (shortcuts)

- **Static, first-order.** Dynamic dispatch is not resolved: `getattr`,
  instance-method calls (`self.x()`), and indirect calls like argparse's
  `args.func()` break the chain. A target behind such a call reads as *not
  reachable* even if it runs. Treat "not reachable" as "no static path found,"
  not proof of safety.
- `import *`, name reassignment, and conditionally-rebound names aren't tracked.
- Roots default to every module's top-level code (conservative: errs toward
  reachable). Use `--entry` for a precise entrypoint.
- Analyzes only the source trees you point it at; it does not descend into
  installed packages unless you include them.
