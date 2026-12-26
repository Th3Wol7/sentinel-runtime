# reachability — Function Reachability Engine (design)

Not built yet. Turns "library vulnerable" into "practically exploitable?" by
resolving, per vulnerable **function**:

1. Is the vulnerable function present in a loaded module?
2. Is it called? (static + runtime call graph)
3. Is it reachable from an entrypoint / the attack surface?
4. Internet-reachable? Privileged? In the current process?
5. Does a viable exploit chain exist?

Consumes the loaded/executed set from [`../agent`](../agent) and the memory map
from [`../memory-parser`](../memory-parser); feeds results to the risk engine and
[`../graph-engine`](../graph-engine).
