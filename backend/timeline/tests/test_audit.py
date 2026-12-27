from sentinel_timeline import audit, procdiff
from sentinel_timeline.events import order

RECORDS = [
    {"ts": 50.0, "actor": "alice", "action": "login", "target": "viewer"},
    {"ts": 70.0, "actor": "root", "action": "login", "target": "admin"},
    {"ts": 80.0, "actor": "root", "action": "remove_agent", "target": "abc"},  # ignored (not a timeline kind)
]


def test_login_becomes_user_login_and_admin_escalates():
    events = audit.from_audit(RECORDS)
    kinds = sorted(e.kind for e in events)
    assert kinds == ["privilege_escalation", "user_login", "user_login"]
    admin_escalation = [e for e in events if e.kind == "privilege_escalation"]
    assert admin_escalation[0].subject == "root"


def test_host_and_control_plane_events_merge_in_time_order():
    host_events = procdiff.diff(
        {"procs": {}},
        {"ts": 60.0, "host": "n1", "procs": {"9": {"comm": "x", "ppid": "1", "euid": 0}}},
    )
    merged = order(host_events + audit.from_audit(RECORDS))
    times = [e.ts for e in merged]
    assert times == sorted(times)
    assert times[0] == 50.0  # alice login first
