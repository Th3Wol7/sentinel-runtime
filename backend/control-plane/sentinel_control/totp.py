"""TOTP multi-factor auth (RFC 6238), stdlib only. Compatible with Google
Authenticator, Authy, 1Password, etc."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


def generate_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _code_at(secret_b32: str, counter: int) -> str:
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(secret_b32 + pad)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    num = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{num % 1_000_000:06d}"


def verify(secret_b32: str, code: str, now: float | None = None, skew: int = 1) -> bool:
    """Accept a 6-digit code within +/- `skew` 30s windows (clock drift)."""
    counter = int(now if now is not None else time.time()) // 30
    code = str(code).strip().zfill(6)
    return any(hmac.compare_digest(_code_at(secret_b32, counter + i), code) for i in range(-skew, skew + 1))


def provisioning_uri(secret: str, username: str, issuer: str = "Sentinel Runtime") -> str:
    label = f"{quote(issuer)}:{quote(username)}"
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
