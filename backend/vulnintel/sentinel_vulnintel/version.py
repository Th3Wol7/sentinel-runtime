"""Version ordering across ecosystems.

Handles the common cases numeric-dotted compare got wrong: multi-digit segments
(1.10 > 1.9), and pre-releases (1.0.0-rc1 < 1.0.0). Good for PyPI / npm / Go /
NuGet / Maven release lines.
"""
from __future__ import annotations


def _parse(v: str) -> tuple[tuple[int, ...], str]:
    v = v.strip().lstrip("vV")
    core = v.split("+", 1)[0]  # drop build metadata
    core, _, pre = core.partition("-")
    nums = tuple(int("".join(c for c in p if c.isdigit()) or 0) for p in core.split("."))
    return nums, pre


def less(a: str, b: str) -> bool:
    """True if version `a` is strictly below `b`."""
    na, pa = _parse(a)
    nb, pb = _parse(b)
    # pad to equal length for a fair numeric compare
    width = max(len(na), len(nb))
    na += (0,) * (width - len(na))
    nb += (0,) * (width - len(nb))
    if na != nb:
        return na < nb
    # same core release: a pre-release is lower than the release; else compare pre tags
    if pa == pb:
        return False
    if pa == "":
        return False  # a is the release, not below b's pre-release
    if pb == "":
        return True  # a is a pre-release, below the release b
    return pa < pb
