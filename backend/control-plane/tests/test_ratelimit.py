"""Login brute-force throttle: unit behavior + end-to-end lockout via the server."""
import json
import threading
import urllib.error
import urllib.request

import pytest
from sentinel_control.ratelimit import LoginLimiter
from sentinel_control.server import make_server
from sentinel_control.store import Store


class _Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


def test_blocks_after_threshold_and_resets():
    clk = _Clock()
    lim = LoginLimiter(max_failures=3, window=100.0, time_fn=clk)
    assert not lim.blocked("ip")
    for _ in range(3):
        lim.record_failure("ip")
    assert lim.blocked("ip")
    assert lim.retry_after("ip") > 0
    lim.reset("ip")  # a success clears it
    assert not lim.blocked("ip")


def test_failures_age_out_of_the_window():
    clk = _Clock()
    lim = LoginLimiter(max_failures=2, window=100.0, time_fn=clk)
    lim.record_failure("ip"); lim.record_failure("ip")
    assert lim.blocked("ip")
    clk.t += 101  # both failures are now older than the window
    assert not lim.blocked("ip")


def test_zero_disables_the_limiter():
    lim = LoginLimiter(max_failures=0)
    for _ in range(50):
        lim.record_failure("ip")
    assert not lim.blocked("ip")


def test_keys_are_independent():
    lim = LoginLimiter(max_failures=1, window=100.0, time_fn=_Clock())
    lim.record_failure("a")
    assert lim.blocked("a") and not lim.blocked("b")


def test_server_locks_out_then_429(monkeypatch):
    store = Store()
    store.create_user("ada", "correct-horse", "admin")
    httpd = make_server(store, "root-tok", "enroll", port=0, limiter=LoginLimiter(max_failures=3, window=900.0))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    h, p = httpd.server_address
    base = f"http://{h}:{p}"

    def login(pw):
        req = urllib.request.Request(
            f"{base}/v1/login", data=json.dumps({"username": "ada", "password": pw}).encode(),
            method="POST", headers={"Content-Type": "application/json"},
        )
        return urllib.request.urlopen(req)

    try:
        # Three wrong attempts -> 401, then the fourth is throttled -> 429,
        # and even the *correct* password is blocked while locked out.
        for _ in range(3):
            with pytest.raises(urllib.error.HTTPError) as e:
                login("wrong")
            assert e.value.code == 401
        with pytest.raises(urllib.error.HTTPError) as e:
            login("correct-horse")
        assert e.value.code == 429
        assert int(e.value.headers.get("Retry-After", "0")) > 0
    finally:
        httpd.shutdown()


def test_successful_login_clears_the_counter():
    store = Store()
    store.create_user("ada", "correct-horse", "admin")
    httpd = make_server(store, "root-tok", "enroll", port=0, limiter=LoginLimiter(max_failures=3, window=900.0))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    h, p = httpd.server_address
    base = f"http://{h}:{p}"

    def login(pw):
        req = urllib.request.Request(
            f"{base}/v1/login", data=json.dumps({"username": "ada", "password": pw}).encode(),
            method="POST", headers={"Content-Type": "application/json"},
        )
        return urllib.request.urlopen(req)

    try:
        for _ in range(2):  # below the threshold
            with pytest.raises(urllib.error.HTTPError):
                login("wrong")
        with login("correct-horse") as r:  # success resets the counter
            assert json.loads(r.read())["role"] == "admin"
        for _ in range(2):  # two more wrongs should not be enough to lock out
            with pytest.raises(urllib.error.HTTPError) as e:
                login("wrong")
            assert e.value.code == 401
    finally:
        httpd.shutdown()
