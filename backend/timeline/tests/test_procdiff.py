from sentinel_timeline import procdiff
from sentinel_timeline.events import order

OLD = {
    "ts": 100.0,
    "host": "node-1",
    "procs": {
        "10": {"comm": "nginx", "ppid": "1", "euid": 1000, "maps": ["/lib/libc.so.6"], "fds": ["/var/log/a"], "conns": []},
        "20": {"comm": "old", "ppid": "1", "euid": 0, "maps": [], "fds": [], "conns": []},
    },
}
NEW = {
    "ts": 160.0,
    "host": "node-1",
    "procs": {
        # pid 20 terminated; pid 10 gained a lib, an injected module, a file, a conn, and escalated
        "10": {
            "comm": "nginx",
            "ppid": "1",
            "euid": 0,
            "maps": ["/lib/libc.so.6", "/usr/lib/libssl.so.3", "/tmp/evil.so (deleted)"],
            "fds": ["/var/log/a", "/etc/shadow"],
            "conns": ["tcp 203.0.113.9:443"],
        },
        "30": {"comm": "bash", "ppid": "10", "euid": 0, "maps": [], "fds": [], "conns": []},
    },
}


def test_diff_reconstructs_every_host_event_kind():
    kinds = {e.kind for e in procdiff.diff(OLD, NEW)}
    assert kinds == {
        "process_created",      # pid 30
        "process_terminated",   # pid 20
        "library_loaded",       # libssl
        "module_injected",      # /tmp/evil.so (deleted)
        "file_opened",          # /etc/shadow
        "network_connection",   # 203.0.113.9:443
        "privilege_escalation", # euid 1000 -> 0
    }


def test_injected_vs_normal_library():
    events = {e.detail: e.kind for e in procdiff.diff(OLD, NEW)}
    assert events["/usr/lib/libssl.so.3"] == "library_loaded"
    assert events["/tmp/evil.so (deleted)"] == "module_injected"


def test_new_process_does_not_spam_library_events():
    # A newly created process reports process_created, not a library_loaded per map.
    kinds = [e.kind for e in procdiff.diff(OLD, NEW) if e.subject.startswith("30:")]
    assert kinds == ["process_created"]


def test_events_are_ordered_by_time():
    a = procdiff.diff(OLD, NEW)
    assert order(a) == sorted(a, key=lambda e: (e.ts, e.kind, e.subject, e.detail))
