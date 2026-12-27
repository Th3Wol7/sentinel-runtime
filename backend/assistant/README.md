# assistant — evidence-grounded AI investigation assistant

Answers incident questions **only from the evidence you give it**, with
citations — not a chatbot. It retrieves the most relevant evidence, puts just
that in front of the model, and instructs it to cite item numbers and say
"Insufficient evidence" rather than hallucinate.

Works with **the major hosted LLM APIs and any local OpenAI-compatible
server** (Ollama, llama.cpp, vLLM) — selected via `SENTINEL_AI_PROVIDER`. Stdlib only.

## Use

```bash
# evidence: a control-plane case export, orchestrator findings, or any JSON list
SENTINEL_AI_PROVIDER=anthropic SENTINEL_AI_API_KEY=sk-... \
  sentinel-assist "Why is this critical?" --evidence case.json
```

| Env | Purpose |
|-----|---------|
| `SENTINEL_AI_PROVIDER` | `anthropic` \| `openai` \| `google` \| `openrouter` \| `local` |
| `SENTINEL_AI_API_KEY` | provider key (not needed for `local`) |
| `SENTINEL_AI_MODEL` | override the default model |
| `SENTINEL_AI_BASE_URL` | for `local`/self-hosted (e.g. `http://localhost:11434/v1`) |

In the platform it runs **server-side** in the control plane (`/v1/assist`), so
the key stays on the server and the dashboard never sees it.

## Tests

```bash
pytest -q   # 9: retrieval ranking, grounded prompt + citation parsing,
            # insufficient-evidence handling, request-building for all 5
            # providers, and a live round-trip against a mock OpenAI server
```

## Known limits

- Retrieval is term-overlap (lexical), not embeddings — fine for the structured
  evidence here; swap in a vector index for prose corpora.
- Grounding + citations constrain hallucination but don't eliminate it; the
  answer always ships with the exact evidence it was shown.
