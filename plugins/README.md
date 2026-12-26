# plugins — Language & source plugins (design)

Not built yet. Per-runtime acquisition/recovery plugins behind one interface:
CPython, JVM, Go, Node, .NET; and vuln sources (OSV, NVD, GitHub Advisories,
CISA KEV, FIRST EPSS). The Python agent in [`../agent`](../agent) is the
reference implementation of the recovery side.
