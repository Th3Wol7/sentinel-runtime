"""sentinel-control: run the control plane.

    SENTINEL_ADMIN_TOKEN=... SENTINEL_ENROLL_TOKEN=... \
      sentinel-control --db agents.db --host 0.0.0.0 --port 8787

Tokens come from the environment so they never land in argv or logs. Pass
--tls-cert/--tls-key to serve HTTPS.
"""
from __future__ import annotations

import argparse
import os
import secrets

from .ratelimit import LoginLimiter
from .server import create_app, make_server
from .store import Store, database_path


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-control", description=__doc__)
    p.add_argument("--db", default=":memory:")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    args = p.parse_args(argv)

    admin = os.environ.get("SENTINEL_ADMIN_TOKEN")
    enroll = os.environ.get("SENTINEL_ENROLL_TOKEN")
    production = os.getenv("SENTINEL_PRODUCTION") == "1"
    path = database_path(args.db)
    if production:
        if (not admin or not enroll or admin == enroll or min(len(admin), len(enroll)) < 32
                or not path or path == ":memory:" or os.getenv("SENTINEL_CORS_ORIGINS") == "*"
                or os.getenv("SENTINEL_LDAP_ALLOW_INSECURE") == "1"):
            p.error("Production requires persistent storage, separate strong tokens and secure origins")
        if (args.tls_cert or args.tls_key or args.host not in {"127.0.0.1", "::1"}
                or os.getenv("SENTINEL_TLS_PROXY") != "1"):
            p.error("Production requires a loopback listener behind a TLS proxy and SENTINEL_TLS_PROXY=1")
    if not admin or not enroll:
        admin = admin or secrets.token_urlsafe(24)
        enroll = enroll or secrets.token_urlsafe(24)
        print("No tokens in env; generated ephemeral ones for this run:")
        print(f"  SENTINEL_ADMIN_TOKEN={admin}")
        print(f"  SENTINEL_ENROLL_TOKEN={enroll}")

    origins_env = os.environ.get("SENTINEL_CORS_ORIGINS", "")
    origins: object = "*" if origins_env.strip() == "*" else set(filter(None, (o.strip() for o in origins_env.split(","))))

    store = Store(path)
    # Seed an initial admin login so an operator can sign in to the dashboard.
    admin_user = os.environ.get("SENTINEL_ADMIN_USER")
    admin_pass = os.environ.get("SENTINEL_ADMIN_PASSWORD")
    if admin_user and admin_pass:
        try:
            store.create_user(admin_user, admin_pass, "admin")
            print(f"seeded admin user '{admin_user}'")
        except ValueError:
            pass  # already exists

    # Optional external auth: OIDC/OAuth (any provider incl. Entra ID / AD) and LDAP/AD.
    auth = {
        "oidc_userinfo": os.environ.get("SENTINEL_OIDC_USERINFO_URL"),
        "oidc_required_group": os.environ.get("SENTINEL_OIDC_REQUIRED_GROUP"),
        "oidc_issuer": os.environ.get("SENTINEL_OIDC_ISSUER"),
        "oidc_tenant": os.environ.get("SENTINEL_OIDC_TENANT"),
        "oidc_admin_group": os.environ.get("SENTINEL_OIDC_ADMIN_GROUP"),
        "oidc_groups_claim": os.environ.get("SENTINEL_OIDC_GROUPS_CLAIM", "groups"),
        "oidc_email_claim": os.environ.get("SENTINEL_OIDC_EMAIL_CLAIM", "email"),
        "ldap_url": os.environ.get("SENTINEL_LDAP_URL"),
        "ldap_user_dn": os.environ.get("SENTINEL_LDAP_USER_DN", "uid={username},ou=people,dc=example,dc=com"),
        "ldap_role": os.environ.get("SENTINEL_LDAP_ROLE", "viewer"),
        # Allow a plaintext ldap:// bind (credentials in the clear) — test/dev only.
        "ldap_allow_insecure": os.environ.get("SENTINEL_LDAP_ALLOW_INSECURE", "").lower() in ("1", "true", "yes"),
    }

    # Login brute-force throttle (0 failures disables it).
    limiter = LoginLimiter(
        max_failures=int(os.environ.get("SENTINEL_LOGIN_MAX_FAILURES", "10")),
        window=float(os.environ.get("SENTINEL_LOGIN_WINDOW", "900")),
    )
    if not args.tls_cert and not args.tls_key:
        from waitress import serve
        from .isolated import MAX_UPLOAD
        app = create_app(store, admin, enroll, origins, auth, limiter)
        serve(app, host=args.host, port=args.port, threads=8, connection_limit=64,
              max_request_body_size=MAX_UPLOAD, channel_timeout=60, expose_tracebacks=False)
        return 0
    if not args.tls_cert or not args.tls_key:
        p.error("Provide both TLS certificate and key")
    httpd = make_server(store, admin, enroll, args.host, args.port, args.tls_cert, args.tls_key, origins, auth, limiter)
    scheme = "https" if args.tls_cert else "http"
    print(f"control plane listening on {scheme}://{args.host}:{args.port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
