"""LDAP/AD simple-bind: BER round-trip + a mock directory, and server wiring."""
import json
import socketserver
import threading
import urllib.error
import urllib.request

import pytest
from sentinel_control import ldapauth
from sentinel_control.server import make_server
from sentinel_control.store import Store


def bind_response(code: int) -> bytes:
    inner = bytes([0x0A, 0x01, code]) + bytes([0x04, 0x00]) + bytes([0x04, 0x00])
    br = bytes([0x61, len(inner)]) + inner
    val = bytes([0x02, 0x01, 0x01]) + br  # messageID 1 + BindResponse
    return bytes([0x30, len(val)]) + val


class _Dir(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(4096)
        self.request.sendall(bind_response(0 if b"goodpass" in data else 49))


@pytest.fixture()
def ldap_url():
    srv = socketserver.TCPServer(("127.0.0.1", 0), _Dir)
    srv.allow_reuse_address = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    h, p = srv.server_address
    yield f"ldap://{h}:{p}"
    srv.shutdown()


def test_ber_result_code_parses():
    assert ldapauth._bind_result_code(bind_response(0)[2:]) == 0
    assert ldapauth._bind_result_code(bind_response(49)[2:]) == 49


def test_simple_bind_success_and_failure(ldap_url):
    dn = "uid={username},ou=people,dc=example,dc=com"
    assert ldapauth.authenticate("ada", "goodpass", url=ldap_url, user_dn=dn)
    assert not ldapauth.authenticate("ada", "wrong", url=ldap_url, user_dn=dn)
    assert not ldapauth.authenticate("ada", "", url=ldap_url, user_dn=dn)  # no anonymous bind


def test_server_login_via_ldap(ldap_url):
    httpd = make_server(
        Store(), "root-tok", "enroll", port=0,
        auth={"ldap_url": ldap_url, "ldap_user_dn": "uid={username},dc=x", "ldap_role": "viewer"},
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
