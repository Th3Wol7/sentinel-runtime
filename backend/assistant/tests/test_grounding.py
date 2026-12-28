from sentinel_assistant.assistant import answer


def test_contradiction_and_invented_citation():
    records = [{"kind": "library", "key": "widget", "loaded": False}]
    result = answer("widget", records, complete=lambda *_: "Attacker loaded widget [1]")
    assert "Attacker" not in result["answer"] and "false" in result["answer"]
    for text in ("Made up [9]", "Exploit confirmed", "Mixed [1] [99]"):
        assert answer("widget", records, complete=lambda *_: text)["category"] == "Unknown"
    assert answer("widget", [], complete=lambda *_: "Invented [1]")["cited"] == []
