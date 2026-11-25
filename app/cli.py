"""Command line tools:
   python -m app.cli create-admin you@example.com [--name "Your Name"] [--password ...]
   python -m app.cli import-legacy path/to/licenses.json      (keys from the old Node license server)
"""
import argparse
import getpass
import json
import sys
from datetime import datetime, timezone

from sqlalchemy import select

from . import models  # noqa: F401
from .db import Base, SessionLocal, engine
from .models import License, LicenseDevice, User
from .security import hash_password
from .seed import seed
from .services import ServiceError, create_license, create_user, norm_email


def create_admin(args) -> int:
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        seed(db)
        email = norm_email(args.email)
        pw = args.password or getpass.getpass("Password (min 8 characters): ")
        u = db.scalar(select(User).where(User.email == email))
        try:
            if u:
                u.role, u.is_active, u.deleted_at = "admin", True, None
                u.password_hash = hash_password(pw)
                u.token_version += 1
                print(f"{email} already existed: now an administrator with the new password.")
            else:
                create_user(db, name=args.name, email=email, phone="", password=pw, role="admin")
                print(f"Administrator {email} created.")
            db.commit()
        except ServiceError as e:
            print("Error:", e.message)
            return 1
    return 0


def import_legacy(args) -> int:
    with open(args.file, encoding="utf-8") as f:
        data = json.load(f)
    old = data.get("licenses", data)
    Base.metadata.create_all(engine)
    added = skipped = 0
    with SessionLocal() as db:
        for key, l in old.items():
            key = key.strip().upper()
            if db.scalar(select(License.id).where(License.key == key)):
                skipped += 1
                continue
            owner = db.scalar(select(User).where(User.email == norm_email(l.get("owner", "")))) if l.get("owner") else None
            lic = create_license(db, user_id=owner.id if owner else None, credits=int(l.get("credits", 0)), devices=int(l.get("devices", 1)),
                                 note=l.get("note", "") or "Imported")
            lic.key = key  # keep the key customers already have
            lic.used = int(l.get("used", 0))
            lic.credits_total = lic.credits + lic.used
            lic.disabled = bool(l.get("disabled"))
            try:
                lic.created_at = datetime.fromisoformat(str(l["created"]).replace("Z", "+00:00"))
            except (KeyError, ValueError):
                pass
            for m in l.get("machines", []):
                lic.machines.append(LicenseDevice(machine=str(m)[:64]))
            added += 1
        db.commit()
    print(f"Imported {added} license(s), skipped {skipped} that already exist.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("create-admin")
    a.add_argument("email")
    a.add_argument("--name", default="Admin")
    a.add_argument("--password", default="")
    a.set_defaults(fn=create_admin)
    i = sub.add_parser("import-legacy")
    i.add_argument("file")
    i.set_defaults(fn=import_legacy)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
