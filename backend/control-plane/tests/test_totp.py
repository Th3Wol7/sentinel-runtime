"""TOTP MFA: known-answer (RFC 6238) + round-trip + drift tolerance."""
import base64

from sentinel_control import totp

# RFC 6238 test key "12345678901234567890" in base32.
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


def test_rfc6238_known_answer():
    # At T=59s (counter 1) the SHA1 6-digit code is 287082.
    assert totp._code_at(RFC_SECRET, 59 // 30) == "287082"


def test_verify_roundtrip_and_drift():
    now = 1_000_000
    code = totp._code_at(RFC_SECRET, now // 30)
    assert totp.verify(RFC_SECRET, code, now=now)
    assert totp.verify(RFC_SECRET, code, now=now + 30)  # prev window within skew
    wrong = "654321" if code != "654321" else "123456"
    assert not totp.verify(RFC_SECRET, wrong, now=now, skew=0)


def test_generated_secret_is_valid_base32():
    s = totp.generate_secret()
    base64.b32decode(s + "=" * ((8 - len(s) % 8) % 8))  # raises if malformed
    assert totp.provisioning_uri(s, "alice").startswith("otpauth://totp/")
