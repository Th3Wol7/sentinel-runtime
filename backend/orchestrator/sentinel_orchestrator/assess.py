"""Compromise assessment: fuse memory-forensics evidence with the vulnerability
findings, host context, and the event timeline into ONE verdict with a
confidence and an evidence chain.

The differentiator over any single scanner is the *chain*: tying how an attacker
could get in (a reachable, known-exploited library on an exposed host) to what
they then did (injected code, a hidden module, a privilege jump). The score is
transparent — the sum of the contributions below — and the result is never a
confident "clean": a capture can be lied to, so absence of evidence is reported
as exactly that.
"""
from __future__ import annotations

# Hard artifacts: memory evidence that, at high confidence, is compromise on its
# own. (rwx / suspicious_backing are softer — real but higher false-positive.)
HARD_KINDS = {"signature", "hidden_module", "floating_header", "unbacked_exec", "malfind"}

EVIDENCE_WEIGHT = {
    "signature": 50,
    "hidden_module": 45,
    "floating_header": 40,
    "unbacked_exec": 30,
    "malfind": 30,
    "suspicious_backing": 20,
    "rwx": 18,
    "ioc": 4,
}
CONFIDENCE_MULT = {"high": 1.0, "medium": 0.5, "low": 0.25}
TIMELINE_WEIGHT = {"module_injected": 25, "privilege_escalation": 15, "network_connection": 3}
TIMELINE_LABEL = {
    "module_injected": "module injected",
    "privilege_escalation": "privilege escalation",
    "network_connection": "outbound connection",
}

CAVEAT = (
    "A memory capture is produced by the host it describes; a kernel-level rootkit "
    "can hide from the dumper, and acquisition may omit regions. Treat a negative "
    "result as 'no evidence found', not proof the host is clean."
)


def _clamp(x: float) -> float:
    return max(0.0, min(100.0, round(x, 1)))


def assess(evidence: list[dict] | None = None, findings: list[dict] | None = None,
           context: dict | None = None, timeline: list[dict] | None = None) -> dict:
    evidence = evidence or []
    findings = findings or []
    context = context or {}
    timeline = timeline or []

    score = 0.0
    chain: list[str] = []

    # 1. Entry point: a reachable, known-exploited vuln (optionally internet-exposed).
    reachable_kev = [f for f in findings if f.get("reachable") is True and f.get("kev")]
    exposed = bool(context.get("internet_exposed"))
    if reachable_kev:
        f = max(reachable_kev, key=lambda r: r.get("risk", 0))
        score += 12
        where = "an internet-exposed " if exposed else "a "
        chain.append(
            f"Entry point: {f.get('cve', '?')} in {f.get('distribution', '?')} is reachable and "
            f"known-exploited on {where}host."
        )
    elif exposed:
        score += 5

    # 2. Memory artifacts (the "what they did").
    hard = 0
    for e in evidence:
        score += EVIDENCE_WEIGHT.get(e.get("kind", ""), 0) * CONFIDENCE_MULT.get(e.get("confidence", "medium"), 0.5)
        if e.get("kind") in HARD_KINDS and e.get("confidence") == "high":
            hard += 1
            chain.append(f"Artifact: {e.get('detail', e.get('kind'))}")

    # 3. Timeline corroboration.
    tl_hits = 0
    for ev in timeline:
        kind = ev.get("kind", "")
        w = TIMELINE_WEIGHT.get(kind, 0)
        if w:
            score += w
            tl_hits += 1
            label = TIMELINE_LABEL.get(kind, kind)
            chain.append(f"Timeline: {label} — {ev.get('subject', '')} {ev.get('detail', '')}".strip())

    # 4. Privilege context nudges the score; it never stands alone.
    if context.get("root") or context.get("privileged"):
        score += 4

    score = _clamp(score)

    # Verdict bands. "compromised" requires at least one high-confidence hard
    # artifact so exposure or soft signals alone can't assert a breach.
    if score >= 60 and hard >= 1:
        verdict = "compromised"
    elif score >= 25:
        verdict = "suspicious"
    elif reachable_kev or exposed:
        verdict = "exposed"
    else:
        verdict = "no_evidence"

    # Confidence = corroboration across independent signal classes.
    classes = sum([
        bool(hard),
        bool(tl_hits),
        any(e.get("kind") == "signature" for e in evidence),
        bool(reachable_kev),
    ])
    confidence = "high" if classes >= 2 else "medium" if classes == 1 else "low"

    return {
        "verdict": verdict,
        "confidence": confidence,
        "score": score,
        "summary": _summary(verdict, confidence, hard, tl_hits, bool(reachable_kev)),
        "chain": chain,
        "caveats": [CAVEAT],
    }


def _summary(verdict: str, confidence: str, hard: int, tl_hits: int, entry: bool) -> str:
    if verdict == "compromised":
        bits = []
        if entry:
            bits.append("a viable exploitation path")
        if hard:
            bits.append(f"{hard} in-memory artifact{'s' if hard != 1 else ''} of code execution")
        if tl_hits:
            bits.append("corroborating timeline events")
        return f"{confidence.title()}-confidence compromise: " + ", ".join(bits) + "."
    if verdict == "suspicious":
        return "Suspicious activity found; not conclusive — review the evidence chain."
    if verdict == "exposed":
        return "No compromise evidence, but a reachable/known-exploited exposure that should be fixed."
    return "No compromise evidence in this capture."
