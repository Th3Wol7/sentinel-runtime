"""User accounts, sessions, RBAC roles, audit — no network."""
from sentinel_control.store import Store


def test_create_and_verify_user():
    s = Store()
    s.create_user("alice", "s3cret", "admin")
    assert s.verify_user("alice", "s3cret") == "admin"
    assert s.verify_user("alice", "wrong") is None
    assert s.verify_user("nobody", "s3cret") is None


def test_passwords_are_not_stored_in_plaintext():
    s = Store()
    s.create_user("bob", "hunter2")
    row = s._db.execute("SELECT pw_hash, salt FROM users WHERE username='bob'").fetchone()
    assert "hunter2" not in row["pw_hash"] and "hunter2" not in row["salt"]


def test_duplicate_user_and_bad_role_rejected():
    s = Store()
    s.create_user("alice", "pw")
    try:
        s.create_user("alice", "pw2")
        assert False, "expected duplicate to raise"
    except ValueError:
        pass
    try:
        s.create_user("carol", "pw", "superuser")
        assert False, "expected bad role to raise"
    except ValueError:
        pass


def test_set_password_and_delete():
    s = Store()
    s.create_user("alice", "old", "viewer")
    assert s.set_password("alice", "new")
    assert s.verify_user("alice", "new") == "viewer"
    assert s.delete_user("alice")
    assert s.verify_user("alice", "new") is None


def test_sessions_resolve_and_expire():
    s = Store()
    tok = s.create_session("alice", "admin", ttl=100)
    assert s.resolve_session(tok) == {"username": "alice", "role": "admin"}
    assert s.resolve_session("bogus") is None
    expired = s.create_session("bob", "viewer", ttl=-1)
    assert s.resolve_session(expired) is None  # past expiry


def test_audit_records_newest_first():
    s = Store()
    s.audit("alice", "create_user", "bob")
    s.audit("alice", "remove_agent", "abc")
    log = s.list_audit()
    assert log[0]["action"] == "remove_agent" and log[1]["actor"] == "alice"
