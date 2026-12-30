# Investigation assistant

**What evidence supports this finding?** Ask about a package, process or advisory in a Sentinel case export, a runtime report or a findings array. Include the package name or advisory ID in your question so the retriever can match it.

For a known example, install the [analysis tools](../../docs/user-guide.md#install-the-analysis-tools), configure the provider below and generate the [validation report](../../sentinel-validation/README.md). Use synthetic evidence for the first request.

```sh
sentinel-assist "What evidence supports CVE-2020-14343?" --evidence validation-run/investigation.json --json
```

## Configure where evidence goes

Install this package in the environment that runs the CLI or control plane. Set `SENTINEL_AI_PROVIDER`, `SENTINEL_AI_MODEL` and the provider's connection settings. For a local server, use `local` and set `SENTINEL_AI_BASE_URL` to its API base. Keep any required `SENTINEL_AI_API_KEY` on the server.

The provider receives the question and ranked records. Use a provider authorized to process that data. The provider selects references. Sentinel writes the explanation from the selected fields and suggests checks based on whether a call was recorded or a path was inferred. Notes and provider prose cannot supply facts.

## Check an answer

The dashboard uses `POST /v1/assist`. Citation numbers refer to the returned `evidence` list, starting at 1. The `cited` list contains only the selected records. Invalid references or a lack of relevant records yield `Insufficient evidence.` An explanation describes the supplied records. It cannot authenticate the capture or prove exploitability.

For a claim about execution, open the cited record and compare the version and exact function name. The sample contains `yaml.load`. If a citation only identifies the package or a source path, the call remains unconfirmed. If the answer lacks evidence, check the selected case, the spelling of the advisory ID and whether the records were ingested.

Run `pytest -q` in this directory to check retrieval, citations and provider adapters.
