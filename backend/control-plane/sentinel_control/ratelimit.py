"""In-memory brute-force throttle for the login endpoint.

After `max_failures` failed logins from the same source within `window` seconds,
further attempts are blocked until the window rolls forward. Keyed per-process,
which is appropriate for a single control plane.

Keyed by client IP (the attacker's identifier) rather than username, so an
attacker cannot lock a victim out of their own account by spraying their
username — a spraying source is what gets throttled.
"""
from __future__ import annotations

import threading
import time


class LoginLimiter:
    def __init__(self, max_failures: int = 10, window: float = 900.0, time_fn=time.monotonic):
        self.max_failures = max_failures
        self.window = window
        self._time = time_fn
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        cutoff = now - self.window
        times = [t for t in self._fails.get(key, ()) if t > cutoff]
        if times:
            self._fails[key] = times
        else:
            self._fails.pop(key, None)
        return times

    def blocked(self, key: str) -> bool:
        if self.max_failures <= 0:
            return False  # disabled
        with self._lock:
            return len(self._recent(key, self._time())) >= self.max_failures

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self._time()
            self._recent(key, now)
            self._fails.setdefault(key, []).append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)

    def retry_after(self, key: str) -> int:
        """Whole seconds until the oldest counted failure ages out of the window."""
        with self._lock:
            now = self._time()
            times = self._recent(key, now)
            if len(times) < self.max_failures:
                return 0
            return max(1, int(self.window - (now - times[0])) + 1)
