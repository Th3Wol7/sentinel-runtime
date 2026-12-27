"""LDAP / Active Directory authentication via a simple bind.

Uses the vetted `ldap3` library rather than hand-rolling BER: correct protocol
handling, proper TLS, and no bespoke parsing of attacker-controllable server
responses. LDAP is an optional feature — `ldap3` is only required if an
`SENTINEL_LDAP_URL` is configured.

Active Directory is LDAP: pass a DN template matching your directory, e.g.
  "uid={username},ou=people,dc=example,dc=com"   (OpenLDAP)
  "{username}@corp.example.com"                    (AD userPrincipalName)

Confidentiality is enforced: a simple bind sends the password, so a plaintext
`ldap://` connection is refused unless `allow_insecure=True` (test/dev only).
Use `ldaps://` in production.
"""
from __future__ import annotations


def _require_ldap3():
    try:
        import ldap3
    except ImportError as exc:  # pragma: no cover - import-guard
        raise RuntimeError(
            "LDAP authentication requires the 'ldap3' package. Install it with "
            "'pip install ldap3' (or 'pip install sentinel-control[ldap]')."
        ) from exc
    return ldap3


def authenticate(
    username: str,
    password: str,
    *,
    url: str,
    user_dn: str,
    timeout: float = 5.0,
    allow_insecure: bool = False,
    connect=None,
) -> bool:
    """Bind to the directory as the user. True only on a successful bind.

    `connect` is an injection point for tests: a callable `(bind_dn, password)`
    returning an object with `.bind()`/`.unbind()`. Production builds a real
    ldap3 connection and refuses a plaintext bind.
    """
    if not password:
        return False  # an empty password is an anonymous bind, not authentication
    bind_dn = user_dn.format(username=username)
    use_ssl = url.startswith("ldaps://")

    if connect is None:
        ldap3 = _require_ldap3()
        if not use_ssl and not allow_insecure:
            raise RuntimeError(
                "refusing to send LDAP credentials over a plaintext connection; "
                "use ldaps:// (or set allow_insecure for testing only)"
            )

        def connect(dn: str, pw: str):
            server = ldap3.Server(url, use_ssl=use_ssl, connect_timeout=timeout, get_info=ldap3.NONE)
            return ldap3.Connection(server, user=dn, password=pw, receive_timeout=timeout, raise_exceptions=False)

    try:
        conn = connect(bind_dn, password)
    except Exception:
        return False  # connection/TLS failure is an auth failure, never an exception to the caller
    try:
        return bool(conn.bind())
    except Exception:
        return False
    finally:
        try:
            conn.unbind()
        except Exception:
            pass
