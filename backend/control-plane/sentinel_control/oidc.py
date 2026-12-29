"""OAuth 2.0 / OIDC bearer validation via the provider's userinfo endpoint.

Works with any OIDC provider (Google, Okta, Microsoft Entra ID / Active
Directory, Keycloak, ...): the client presents the provider's access token, we
validate it by calling userinfo, and map claims to a role. No local crypto —
the provider is the authority. Validated tokens are cached briefly to avoid a
userinfo round-trip on every request.
"""
from __future__ import annotations

import hashlib
import json
import time
import urllib.request

_cache: dict[str, tuple[dict, float]] = {}


def validate(token: str, userinfo_url: str, timeout: float = 5.0, ttl: float = 60.0) -> dict | None:
    now = time.time()
    key = hashlib.sha256((userinfo_url + "\0" + token).encode()).hexdigest()
    hit = _cache.get(key)
    if hit and hit[1] > now:
        return hit[0]
    req = urllib.request.Request(userinfo_url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (configured URL)
            if resp.status != 200:
                return None
            claims = json.load(resp)
    except Exception:
        return None
    if not isinstance(claims, dict):
        return None
    if len(_cache) >= 1024:
        _cache.clear()
    _cache[key] = (claims, now + ttl)
    return claims


def role_for(claims: dict, admin_group: str | None = None, groups_claim: str = "groups") -> str:
    groups = claims.get(groups_claim) or []
    if admin_group and isinstance(groups, list) and admin_group in groups:
        return "admin"
    return "viewer"


def principal(claims: dict, email_claim: str = "email") -> str:
    return claims.get(email_claim) or claims.get("sub") or "oidc-user"

def identity(claims, auth):
    """Optional enterprise restrictions apply to the provider's userinfo response."""
    issuer = auth.get("oidc_issuer")
    tenant = auth.get("oidc_tenant")
    required = auth.get("oidc_required_group")
    group_key = auth.get("oidc_groups_claim", "groups")
    if (issuer and claims.get("iss") != issuer) or (tenant and claims.get("tid") != tenant):
        return None
    groups = claims.get(group_key)
    if required and (not isinstance(groups, list) or required not in groups):
        return None
    if issuer or tenant:
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip():
            return None
        name = "oidc:" + hashlib.sha256(json.dumps([issuer, tenant, subject]).encode()).hexdigest()
    else:
        name = principal(claims, auth.get("oidc_email_claim", "email"))
        if not isinstance(name, str) or name == "oidc-user" or not name.strip():
            return None
    return dict(username=name, role=role_for(claims, auth.get("oidc_admin_group"), group_key))
