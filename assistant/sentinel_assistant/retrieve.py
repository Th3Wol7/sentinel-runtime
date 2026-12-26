"""Rank evidence items by relevance to a question (term overlap).

Keeps the assistant grounded: only the most relevant evidence is put in front of
the model, and only that evidence may be cited.
"""
from __future__ import annotations

import re


def _terms(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9][a-z0-9._-]*", text.lower()))


def _text_of(item) -> str:
    if isinstance(item, dict):
        return " ".join(f"{k} {v}" for k, v in item.items())  # keys are searchable too
    return str(item)


def rank(question: str, items: list, top: int = 6) -> list:
    qt = _terms(question)
    scored = []
    for item in items:
        overlap = len(qt & _terms(_text_of(item)))
        if overlap:
            scored.append((overlap, item))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [item for _, item in scored[:top]]
