# dashboard — React Investigation UI (design)

Not built yet. Analyst-facing incident-response UI:

- Runtime SBOM view (Loaded / Not-Loaded / Executed / Injected)
- Findings ranked by Runtime Risk Score
- Interactive attack graph (from [`../graph-engine`](../graph-engine))
- AI Investigation Assistant: evidence retrieval with citations (function,
  process, memory address, module, container, call stack, CVE, EPSS, KEV) —
  not a chatbot.

Consumes the agent's `scan --json` output as its first data source.
