# Investigation assistant

Ask about a package, process or advisory in a Sentinel case export, a runtime report or a findings array. Include the package name or advisory ID in your question so the retriever can match it.

```sh
sentinel-assist "What evidence supports CVE-2020-14343?" --evidence report.json --json
```

Install this package in the environment that runs the CLI or control plane. Set `SENTINEL_AI_PROVIDER`, `SENTINEL_AI_MODEL` and the provider's connection settings. For a local server, use `local` and set `SENTINEL_AI_BASE_URL` to its API base. Keep any required `SENTINEL_AI_API_KEY` on the server.

The provider receives the question and ranked records. Use a provider authorized to process that data. The provider selects references. Sentinel writes the explanation from the selected fields and suggests checks based on whether a call was recorded or a path was inferred. Notes and provider prose cannot supply facts.

The dashboard uses `POST /v1/assist`. Citation numbers refer to the returned `evidence` list, starting at 1. The `cited` list contains only the selected records. Invalid references or a lack of relevant records yield `Insufficient evidence.` An explanation describes the supplied records. It cannot authenticate the capture or prove exploitability.

Run `pytest -q` in this directory to check retrieval, citations and provider adapters.
