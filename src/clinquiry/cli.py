"""Command-line entry point: ``clinquiry <command>``."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import sys

from .api import Handler
from .core import BadRequest, add_common_arguments, run_common
from .demo import seed_demo
from .service import Clinquiry


def _read_password(args: argparse.Namespace) -> str | None:
    if getattr(args, "password_stdin", False):
        return sys.stdin.readline().rstrip("\n")
    if getattr(args, "generate_password", False):
        return secrets.token_urlsafe(18)
    if getattr(args, "prompt_password", False):
        return getpass.getpass("Password: ")
    return None


def _portal_secret() -> str:
    path = os.environ.get("CLINQUIRY_PORTAL_SECRET_KEY_FILE")
    if path:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    value = os.environ.get("CLINQUIRY_PORTAL_SECRET_KEY", "")
    if not value:
        raise BadRequest("set CLINQUIRY_PORTAL_SECRET_KEY_FILE or CLINQUIRY_PORTAL_SECRET_KEY (>= 32 chars)")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clinquiry", description="Clinquiry API and provider portal (research use only)"
    )
    parser.add_argument("--database", default=os.environ.get("CLINQUIRY_DATABASE", "clinquiry.sqlite3"))
    sub = parser.add_subparsers(dest="command", required=True)
    add_common_arguments(sub, 8083)
    user = sub.add_parser("create-user", help="create a Clinquiry user (provider or admin)")
    user.add_argument("--username", required=True)
    user.add_argument("--display-name", default="")
    user.add_argument("--role", choices=["provider", "admin"], default="provider")
    for target in (user, sub.add_parser("set-password", help="set a portal password")):
        group = target.add_mutually_exclusive_group()
        group.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
        group.add_argument("--prompt-password", action="store_true", help="prompt for the password")
        group.add_argument("--generate-password", action="store_true", help="generate and print one")
    sub.choices["set-password"].add_argument("--username", required=True)
    grant = sub.add_parser("grant", help="allow a user to view a patient")
    grant.add_argument("--username", required=True)
    grant.add_argument("--patient-id", type=int, required=True)
    grant.add_argument("--revoke", action="store_true")
    seed = sub.add_parser("seed-demo", help="insert freshly generated synthetic demo data")
    seed.add_argument("--admin", required=True, help="existing admin username that performs the seed")
    portal = sub.add_parser("serve-portal", help="run the provider portal (Flask development server)")
    portal.add_argument("--host", default="127.0.0.1")
    portal.add_argument("--port", type=int, default=8084)
    portal.add_argument("--tls-cert")
    portal.add_argument("--tls-key")
    portal.add_argument("--insecure-cookies", action="store_true",
                        help="allow session cookies over plain HTTP (loopback testing only)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    service = Clinquiry(args.database)
    try:
        if run_common(args, service, Handler, "Clinquiry API"):
            return 0
        if args.command == "create-user":
            password = _read_password(args)
            user = service.create_user(args.username, args.display_name, args.role, password)
            print(json.dumps(user, indent=2))
            if args.generate_password:
                print(f"generated password (shown once): {password}")
        elif args.command == "set-password":
            password = _read_password(args)
            if password is None:
                raise BadRequest("choose --password-stdin, --prompt-password or --generate-password")
            service.set_password(args.username, password)
            if args.generate_password:
                print(f"generated password (shown once): {password}")
        elif args.command == "grant":
            user = service.user_by_username(args.username)
            if user is None:
                raise BadRequest(f"unknown user {args.username}")
            admin = _first_admin(service)
            service.set_viewable(user["user_id"], args.patient_id, not args.revoke, admin)
        elif args.command == "seed-demo":
            print(json.dumps(seed_demo(service, args.admin)))
        elif args.command == "serve-portal":
            from .portal import create_app
            if args.host not in {"127.0.0.1", "localhost", "::1"} and not args.tls_cert:
                raise BadRequest("non-loopback portal binding requires --tls-cert/--tls-key "
                                 "(or run under a WSGI server behind a TLS proxy)")
            app = create_app(args.database, _portal_secret(), cookie_secure=not args.insecure_cookies)
            ssl_context = (args.tls_cert, args.tls_key) if args.tls_cert else None
            app.run(host=args.host, port=args.port, ssl_context=ssl_context, debug=False)
    except (BadRequest, LookupError, PermissionError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def _first_admin(service: Clinquiry) -> str:
    with service.connect() as db:
        row = db.execute("SELECT username FROM app_users WHERE role='admin' AND active=1 ORDER BY user_id").fetchone()
    if row is None:
        raise BadRequest("create an admin user first (clinquiry create-user --role admin)")
    return row["username"]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
