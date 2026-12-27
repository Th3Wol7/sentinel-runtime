"""LDAP/AD simple-bind via ldap3: real bind against ldap3's mock directory,
confidentiality enforcement, and server login wiring."""
import json
import threading
import urllib.error
import urllib.request

import pytest
from sentinel_control import ldapauth
from sentinel_control.server import make_server
from sentinel_control.store import Store

ldap3 = pytest.importorskip("ldap3")

DN = "uid={username},ou=people,dc=example,dc=com"
ADA_DN = "uid=ada,ou=people,dc=example,dc=com"


def _mock_connect(dn, pw):
    """A ldap3 MOCK_SYNC connection pre-loaded with one user, for a real bind."""
    server = ldap3.Server("mock-server")
    conn = ldap3.Connection(server, user=dn, password=pw, client_strategy=ldap3.MOCK_SYNC)
    conn.strategy.add_entry(ADA_DN, {"objectClass": "inetOrgPerson", "userPassword": "goodpass", "sn": "Lovelace"})
    return conn


def test_simple_bind_success_and_failure():
    assert ldapauth.authenticate("ada", "goodpass", url="ldaps://dir", user_dn=DN, connect=_mock_connect)
    assert not ldapauth.authenticate("ada", "wrong", url="ldaps://dir", user_dn=DN, connect=_mock_connect)


def test_empty_password_is_rejected():
    # An empty password would be an anonymous bind — never treat it as auth.
    assert not ldapauth.authenticate("ada", "", url="ldaps://dir", user_dn=DN, connect=_mock_connect)


def test_refuses_plaintext_bind_by_default():
    # Sending credentials over ldap:// without TLS must be refused.
    with pytest.raises(RuntimeError):
        ldapauth.authenticate("ada", "goodpass", url="ldap://dir", user_dn=DN)


def test_allows_plaintext_only_when_explicitly_opted_in():
    # With allow_insecure + injected connect, the plaintext guard is bypassed (test/dev).
    assert ldapauth.authenticate("ada", "goodpass", url="ldap://dir", user_dn=DN, allow_insecure=True, connect=_mock_connect)


def test_server_login_via_ldap(monkeypatch):
    # Server wiring: an LDAP-authenticated user gets the configured role + a session.
    monkeypatch.setattr(
        ldapauth, "authenticate",
        lambda username, password, **kw: username == "ada" and password == "goodpass",
    )
    httpd = make_server(
        Store(), "root-tok", "enroll", port=0,
        auth={"ldap_url": "ldaps://dir", "ldap_user_dn": DN, "ldap_role": "viewer"},
    )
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
        with login("goodpass") as r:
            assert json.loads(r.read())["role"] == "viewer"
        with pytest.raises(urllib.error.HTTPError) as e:
            login("wrong")
        assert e.value.code == 401
    finally:
        httpd.shutdown()
