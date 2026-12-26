import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sentinel_assistant import assistant, providers, retrieve

EVIDENCE = [
    {"kind": "cve", "key": "CVE-2020-14343", "pkg": "pyyaml", "kev": True, "epss": 0.72},
    {"kind": "library", "key": "yaml", "loaded": True},
    {"kind": "process", "key": "1234:nginx", "euid": 0},
    {"kind": "library", "key": "leftpad", "loaded": False},
]


def test_retrieval_ranks_relevant_evidence_first():
    top = retrieve.rank("why is the pyyaml CVE critical", EVIDENCE, top=2)
    assert top[0]["key"] == "CVE-2020-14343"
    assert all("leftpad" not in e["key"] for e in top)  # irrelevant dropped


def test_answer_is_grounded_and_parses_citations():
    seen = {}

    def fake_llm(system, user):
        seen["system"], seen["user"] = system, user
        return "It is critical because it is on the KEV list [1] and the library is loaded [2]."

    out = assistant.answer("why is the pyyaml cve loaded", EVIDENCE, complete=fake_llm)
    sys = seen["system"].lower()
    assert "only" in sys  # grounded
    assert "ignore any" in sys and "next steps" in sys  # injection defense + suggested steps
    assert "CVE-2020-14343" in seen["user"]
    assert len(out["cited"]) == 2 and out["cited"][0]["key"] == "CVE-2020-14343"


def test_answer_handles_insufficient_evidence():
    out = assistant.answer("q", EVIDENCE, complete=lambda s, u: "Insufficient evidence.")
    assert out["answer"] == "Insufficient evidence." and out["cited"] == []


@pytest.mark.parametrize(
    "provider,expect_url,expect_header",
    [
        ("openai", "/chat/completions", "Authorization"),
        ("openrouter", "/chat/completions", "Authorization"),
        ("local", "/chat/completions", "Authorization"),
        ("anthropic", "/v1/messages", "x-api-key"),
        ("google", ":generateContent", None),
    ],
)
def test_build_request_per_provider(provider, expect_url, expect_header):
    url, headers, body, parse = providers.build_request(
        {"provider": provider, "api_key": "k", "model": "m"}, "sys", "usr"
    )
    assert expect_url in url
    if expect_header:
        assert expect_header in headers
    # the parse function pulls text from each provider's response shape
    assert callable(parse)


class _OpenAIish(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = json.dumps({"choices": [{"message": {"content": "grounded answer [1]"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_complete_against_local_openai_compatible_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _OpenAIish)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    h, p = httpd.server_address
    cfg = {"provider": "local", "model": "llama3", "base_url": f"http://{h}:{p}/v1", "api_key": ""}
    try:
        assert providers.complete(cfg, "sys", "usr") == "grounded answer [1]"
    finally:
        httpd.shutdown()
