"""Minimal LDAP/Active Directory authentication — a simple bind over a socket,
with just enough BER encoding (RFC 4511). stdlib only.

Active Directory is LDAP: pass a DN template matching your directory, e.g.
  "uid={username},ou=people,dc=example,dc=com"   (OpenLDAP)
  "{username}@corp.example.com"                    (AD userPrincipalName)
"""
from __future__ import annotations

import socket
import ssl


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = []
    while n:
        body.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(body)]) + bytes(body)


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def _int(n: int) -> bytes:
    return _tlv(0x02, bytes([n]))


def _octet(s: str) -> bytes:
    return _tlv(0x04, s.encode())


def _bind_request(bind_dn: str, password: str) -> bytes:
    # BindRequest [APPLICATION 0]: version INTEGER(3), name, simple [0] password
    body = _int(3) + _octet(bind_dn) + _tlv(0x80, password.encode())
    bind = _tlv(0x60, body)
    message = _int(1) + bind  # messageID = 1
    return _tlv(0x30, message)  # LDAPMessage SEQUENCE


def _read_tlv(sock: socket.socket) -> tuple[int, bytes]:
    tag = sock.recv(1)
    first = sock.recv(1)[0]
    if first < 0x80:
        length = first
    else:
        length = int.from_bytes(_recv_exactly(sock, first & 0x7F), "big")
    return tag[0], _recv_exactly(sock, length)


def _recv_exactly(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _bind_result_code(message: bytes) -> int | None:
    # LDAPMessage value = messageID INTEGER + BindResponse [APPLICATION 1].
    # Skip the messageID TLV, then the first field of BindResponse is the
    # ENUMERATED resultCode.
    i = 0
    if message[i] != 0x02:  # messageID
        return None
    mlen = message[i + 1]
    i += 2 + mlen
    if message[i] != 0x61:  # BindResponse [APPLICATION 1]
        return None
    blen = message[i + 1]
    resp = message[i + 2 : i + 2 + blen]
    if resp[0] not in (0x0A, 0x02):  # ENUMERATED (or INTEGER) resultCode
        return None
    return resp[2]


def authenticate(username: str, password: str, *, url: str, user_dn: str, timeout: float = 5.0) -> bool:
    """Bind to the directory as the user. True on success (code 0)."""
    if not password:
        return False  # anonymous bind is not authentication
    host, port, use_tls = _parse_url(url)
    bind_dn = user_dn.format(username=username)
    raw = _bind_request(bind_dn, password)
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        if use_tls:
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        sock.sendall(raw)
        tag, value = _read_tlv(sock)
        if tag != 0x30:
            return False
        return _bind_result_code(value) == 0
    finally:
        sock.close()


def _parse_url(url: str) -> tuple[str, int, bool]:
    use_tls = url.startswith("ldaps://")
    rest = url.split("://", 1)[-1]
    host, _, port = rest.partition(":")
    return host, int(port) if port else (636 if use_tls else 389), use_tls
