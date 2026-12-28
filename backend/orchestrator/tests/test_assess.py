"""Compromise verdict: evidence + findings + context + timeline -> one call."""
from sentinel_orchestrator import assess, forensics


def test_full_chain_is_high_confidence_compromise():
    ev = forensics.from_memory_parser({
        "anomalies": [{"kind": "floating_header", "detail": "ELF header at 0x40000 no file", "confidence": "high"}],
        "signature_hits": ["meterpreter"],
        "iocs": [{"kind": "url", "value": "http://203.0.113.9/x"}],
    })
    findings = [{"cve": "CVE-2020-14343", "distribution": "pyyaml", "reachable": True, "kev": True, "risk": 95}]
    timeline = [
        {"kind": "module_injected", "subject": "20:gunicorn", "detail": "from /tmp/evil.so"},
        {"kind": "privilege_escalation", "subject": "61:sh", "detail": "euid 1000 -> 0"},
    ]
    r = assess.assess(ev, findings, {"internet_exposed": True, "root": True}, timeline)
    assert r["verdict"] == "compromised"
    assert r["confidence"] == "high"
    assert r["score"] >= 60
    # the chain ties entry point -> artifact -> timeline
    joined = " ".join(r["chain"])
    assert "Entry point" in joined and "Artifact" in joined and "Timeline" in joined
    assert r["caveats"]  # tamper humility always present


def test_exposure_without_artifacts_is_exposed_not_compromised():
    findings = [{"cve": "CVE-1", "distribution": "x", "reachable": True, "kev": True, "risk": 80}]
    r = assess.assess(evidence=[], findings=findings, context={"internet_exposed": True})
    assert r["verdict"] == "exposed"  # attack surface, no proof of breach
    assert r["verdict"] != "compromised"


def test_jit_tempered_rwx_alone_does_not_assert_compromise():
    # A node JIT RWX region reported at low confidence must not escalate on its own.
    ev = [{"kind": "rwx", "detail": "rwx (node JIT - verify)", "confidence": "low", "source": "memory-parser"}]
    r = assess.assess(ev)
    assert r["verdict"] in ("no_evidence", "suspicious")
    assert r["verdict"] != "compromised"


def test_no_signals_reports_no_evidence_never_clean():
    r = assess.assess()
    assert r["verdict"] == "no_evidence"
    assert r["confidence"] == "low"
    assert "no compromise evidence" in r["summary"].lower()
    assert r["caveats"]
