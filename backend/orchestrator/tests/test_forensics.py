"""Forensic-evidence normalization: memory-parser + Volatility 3 -> one schema.

The live Volatility run can't execute here (no tool, no image), so we test the
graceful-absence path and the JSON normalization against recorded plugin output.
"""
from sentinel_orchestrator import forensics


def test_memory_parser_output_becomes_evidence():
    parsed = {
        "anomalies": [
            {"kind": "unbacked_exec", "detail": "exec at 0xbeef0000 no file", "confidence": "high"},
            {"kind": "rwx", "detail": "rwx at 0xdead0000 (node JIT - verify)", "confidence": "low"},
        ],
        "signature_hits": ["meterpreter"],
        "iocs": [{"kind": "url", "value": "http://203.0.113.9/x.bin"}],
    }
    ev = forensics.from_memory_parser(parsed)
    kinds = {e["kind"] for e in ev}
    assert {"unbacked_exec", "rwx", "signature", "ioc"} <= kinds
    sig = next(e for e in ev if e["kind"] == "signature")
    assert sig["confidence"] == "high" and "meterpreter" in sig["detail"]
    ioc = next(e for e in ev if e["kind"] == "ioc")
    assert ioc["confidence"] == "low"  # a lead, not proof


def test_run_volatility_returns_none_without_the_tool(monkeypatch):
    monkeypatch.setattr(forensics.shutil, "which", lambda _: None)
    assert forensics.run_volatility("/images/mem.raw") is None


def test_volatility_malfind_and_ldrmodules_normalize():
    # Recorded shape of `vol -r json -f img windows.malfind` / windows.ldrmodules.
    results = {
        "windows.malfind.Malfind": [
            {"PID": 1337, "Process": "svchost.exe", "Protection": "PAGE_EXECUTE_READWRITE"},
        ],
        "windows.ldrmodules.LdrModules": [
            {"Pid": 1337, "Process": "svchost.exe", "InLoad": True, "InInit": True, "InMem": True,
             "MappedPath": "C:\\Windows\\System32\\ntdll.dll"},
            {"Pid": 1337, "Process": "svchost.exe", "InLoad": False, "InInit": False, "InMem": True,
             "MappedPath": "\\Device\\HarddiskVolume2\\Temp\\evil.dll"},
        ],
    }
    ev = forensics.from_volatility(results)
    kinds = [e["kind"] for e in ev]
    assert "rwx" in kinds  # malfind RWX region
    assert "hidden_module" in kinds  # the unlinked DLL only
    assert kinds.count("hidden_module") == 1  # the clean ntdll row is not flagged
    hidden = next(e for e in ev if e["kind"] == "hidden_module")
    assert "evil.dll" in hidden["detail"] and hidden["confidence"] == "high"


def test_from_volatility_tolerates_empty():
    assert forensics.from_volatility(None) == []
    assert forensics.from_volatility({}) == []
