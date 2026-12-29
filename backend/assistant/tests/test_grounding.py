from sentinel_assistant.assistant import answer


def test_contradiction_and_invented_citation():
    records = [{"kind": "library", "key": "widget", "loaded": False}]
    result = answer("widget", records, complete=lambda *_: "Attacker loaded widget [1]")
    assert "Attacker" not in result["answer"] and "false" in result["answer"]
    for text in ("Made up [9]", "Exploit confirmed", "Mixed [1] [99]"):
        assert answer("widget", records, complete=lambda *_: text)["category"] == "Unknown"
    assert answer("widget", [], complete=lambda *_: "Invented [1]")["cited"] == []


def test_explanation_uses_recorded_factors_and_distinguishes_paths():
    from sentinel_assistant.cli import _evidence

    finding = {"distribution": "widget", "version": "1.2", "cve": "CVE-2020-14343",
               "states": {"reachable": "inferred"}, "observed_calls": ["widget.load"],
               "risk": 75, "risk_breakdown": {"points": {"loaded": 30, "path": 15}}}
    for obj in ([finding], {"findings": [finding]}):
        result = answer("widget", _evidence(obj), complete=lambda *_: "Compromised [1]")
        assert result["category"] == "Likely"
        assert "inferred" in result["answer"] and "widget.load" not in result["answer"]
        assert "Compromised" not in result["answer"]
        assert "loaded +30" in result["answer"] and "75/100" in result["answer"]
    finding["states"] = {"executed": True, "reachable": "observed"}
    finding.update(risk=100, risk_breakdown={"subtotal": 110, "points": {"severity": 40, "loaded": 30,
                                                                          "execution": 15, "exposure": 15, "kev": 10}})
    result = answer("widget", _evidence([finding]), complete=lambda *_: "[1]")
    assert "caps the subtotal of 110 at 100" in result["answer"]
    assert "widget.load" in result["answer"] and "retest" in result["answer"]
    assert "Exploitability remains unknown" in result["answer"]


def test_notes_and_bad_references_cannot_support_an_answer():
    rows = [{"kind": "note", "key": "widget"}, {"kind": "cve", "key": "widget [9]"}]
    assert answer("widget", rows)["category"] == "Unknown"
    for selection in ("[1] [10000]", "[1] [-1]", "[0]"):
        assert answer("widget", [{"kind": "library", "key": "widget"}],
                      complete=lambda *_: selection)["cited"] == []
