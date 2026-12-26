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

## Dynamic dispatch

Fully resolving dynamic dispatch is undecidable, so this is best-effort:

- **Escape analysis (handled):** a function whose name is used *as a value* —
  callbacks, registries, decorators, argparse `set_defaults(func=handler)` — is
  treated as reachable, because taking its reference is real evidence it can be
  invoked. This fixes the common `args.func()` indirection.
- **Still unresolved:** `getattr(obj, name)()`, instance-method calls bound at
  runtime (`self.x()` where `x` varies), `import *`, and name reassignment. A
  target reachable only through these reads as *not reachable*.
- **The complete fix is runtime evidence.** Static analysis guesses; a runtime
  tracer (`sys.monitoring` / `sys.settrace`, or the memory forensics in
  [`../memory-parser`](../memory-parser)) *observes* which functions executed.
  Merging observed-executed with static-reachable is precise in both directions
  and is the intended next step.

Treat `not reachable` as "no static path found," not proof of safety.

## Known limits (shortcuts)

- `import *`, name reassignment, and conditionally-rebound names aren't tracked.
- Roots default to every module's top-level code (conservative: errs toward
  reachable). Use `--entry` for a precise entrypoint.
- Analyzes only the source trees you point it at; it does not descend into
  installed packages unless you include them.
