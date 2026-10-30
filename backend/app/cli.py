"""Operator CLI.

    python -m app.cli create-admin --email admin@example.com [--name "Admin"] [--invite]
    python -m app.cli verify-audit
"""

import argparse
import getpass
import sys

from sqlalchemy import select

from app.db import new_session
from app.models import User
from app.security.emails import normalize_email
from app.security.passwords import policy_errors, set_password
from app.services import audit
from app.services.users import create_invited_user


def _read_password(email: str) -> str:
    for _ in range(3):
        pw = getpass.getpass("Mật khẩu / Password: ")
        errors = policy_errors(pw, email)
        if errors:
            print(f"Không hợp lệ / Invalid: {', '.join(errors)}", file=sys.stderr)
            continue
        if getpass.getpass("Nhập lại / Repeat: ") != pw:
            print("Không khớp / Does not match", file=sys.stderr)
            continue
        return pw
    raise SystemExit(1)


def create_admin(args: argparse.Namespace) -> int:
    try:
        email = normalize_email(args.email)
    except ValueError:
        print("Email không hợp lệ / invalid email", file=sys.stderr)
        return 2
    with new_session() as db:
        if db.scalar(select(User.id).where(User.email == email)):
            print("Email đã tồn tại / email already exists", file=sys.stderr)
            return 1
        name = args.name or email.split("@")[0]
        if args.invite:
            user = create_invited_user(db, email, name, "admin")
            msg = "Đã gửi email mời / invitation queued"
        else:
            password = _read_password(email)
            user = User(email=email, display_name=name, role="admin", status="active",
                        mfa_required=True)
            db.add(user)
            db.flush()
            set_password(db, user, password)
            msg = "Đã tạo admin / admin created"
        audit.record(db, "user.admin_created", actor_email="cli", target_type="user",
                     target_id=user.id, meta={"email": email, "via": "cli"})
        db.commit()
    print(f"{msg}: {email}")
    print("Lần đăng nhập đầu tiên sẽ yêu cầu bật 2FA / 2FA setup is required at first login.")
    return 0


def verify_audit(_: argparse.Namespace) -> int:
    with new_session() as db:
        ok, bad_id = audit.verify_chain(db)
    if ok:
        print("audit log OK")
        return 0
    print(f"audit log chain BROKEN at id={bad_id}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("create-admin", help="create an administrator account")
    p.add_argument("--email", required=True)
    p.add_argument("--name")
    p.add_argument("--invite", action="store_true",
                   help="send an invitation email instead of prompting for a password")
    p.set_defaults(func=create_admin)

    p = sub.add_parser("verify-audit", help="verify the audit log hash chain")
    p.set_defaults(func=verify_audit)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
