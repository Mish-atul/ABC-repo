"""Administrative commands: migrate, seed, create-user, backup and restore."""

import argparse
import json
import os
import secrets
import sqlite3
import sys
from datetime import timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import select
from sqlalchemy.orm import Session

from .api.deps import ROLES, hash_password
from .config import ROOT, get_settings
from .db import SessionLocal, utcnow
from .demo import seed_demo
from .intel import feeds
from .intel.matching import CATALOGUE
from .intel.refresh import refresh
from .models import Membership, Organisation, Scope, TechnologyFingerprint, User, new_id
from .scope_guard import CATEGORIES
from .store import audit

LAB_NAME = "Local Lab"
SEED_NAME = "AU Public Seed"


def alembic_config(url: str | None = None) -> Config:
    config = Config(str(ROOT / "backend" / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "backend" / "migrations"))
    config.set_main_option("sqlalchemy.url", (url or get_settings().resolved_database_url()).replace("%", "%%"))
    return config


def migrate() -> None:
    command.upgrade(alembic_config(), "head")


def create_user(db: Session, username: str, role: str, password: str) -> User:
    if role not in ROLES:
        raise ValueError(f"Role must be one of: {', '.join(ROLES)}")
    if db.scalar(select(User).where(User.username == username)):
        raise ValueError(f"User {username} already exists")
    user = User(id=new_id(), username=username, role=role, password_hash=hash_password(password))
    db.add(user)
    db.flush()
    for org_id in db.scalars(select(Organisation.id)):
        db.add(Membership(user_id=user.id, organisation_id=org_id))
    audit(
        db, actor="local-cli", action="user.created", object_type="user", object_id=user.id,
        summary=f"{username} as {role}",
    )  # fmt: skip
    return user


def lab_scope(organisation_id: str, port: int = 3000) -> Scope:
    now = utcnow()
    return Scope(
        id=new_id(),
        organisation_id=organisation_id,
        name="Juice Shop on this machine",
        scope_type="LAB",
        hosts=[{"host": "127.0.0.1", "include_subdomains": False}],
        approved_ips=["127.0.0.1/32"],
        ports=[port],
        allowed_methods=["GET"],
        allowed_categories=list(CATEGORIES),
        max_requests_per_job=200,
        max_requests_per_day=2000,
        min_delay_ms=50,
        starts_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(days=90),
        authorising_contact="Local developer",
        authorisation_reference="LAB-SELF-HOSTED",
    )


def seed(db: Session) -> None:
    """Idempotent: creates the two workspaces and the lab scope if they are missing."""
    if not db.scalar(select(Organisation).where(Organisation.name == LAB_NAME)):
        lab = Organisation(
            id=new_id(),
            name=LAB_NAME,
            data_mode="LOCAL_LAB",
            description="Self-hosted OWASP Juice Shop. The only workspace where scans can run.",
        )
        db.add(lab)
        db.flush()
        db.add(lab_scope(lab.id))
    if not db.scalar(select(Organisation).where(Organisation.name == SEED_NAME)):
        db.add(
            Organisation(
                id=new_id(),
                name=SEED_NAME,
                data_mode="PUBLIC_SEED",
                description="Public facts with sources. Not live verified, and never contacted.",
            )
        )
    db.flush()


def _sqlite_path() -> Path:
    url = get_settings().resolved_database_url()
    if not url.startswith("sqlite:///"):
        sys.exit("Backup and restore here cover SQLite only. Use pg_dump and pg_restore for PostgreSQL.")
    return Path(url.removeprefix("sqlite:///"))


def copy_database(source: Path, target: Path) -> None:
    """SQLite's online backup gives a consistent copy while the app is running."""
    if not source.is_file():
        sys.exit(f"No database at {source}")
    target.parent.mkdir(parents=True, exist_ok=True)
    src, dst = sqlite3.connect(source), sqlite3.connect(target)
    try:
        src.backup(dst)
        if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            sys.exit("Integrity check failed on the copy")
    except sqlite3.DatabaseError:
        sys.exit("The source file is not a valid database")
    finally:
        src.close()
        dst.close()


def hosted_start() -> None:
    """Prepare a hosted demo. Only the synthetic workspace exists there, so nothing else can be shown by mistake."""
    if not get_settings().hosted:
        sys.exit("hosted-start is for hosted environments only")
    admin, viewer = os.environ.get("KAV_ADMIN_PASSWORD", ""), os.environ.get("KAV_VIEWER_PASSWORD", "")
    if len(admin) < 12 or len(viewer) < 12 or admin == viewer:
        sys.exit("Set two different passwords of 12 characters or more: KAV_ADMIN_PASSWORD and KAV_VIEWER_PASSWORD")
    migrate()
    with SessionLocal() as db:
        org = seed_demo(db)
        for username, role, password in (("admin", "platform_admin", admin), ("viewer", "executive_reader", viewer)):
            user = db.scalar(select(User).where(User.username == username))
            if user is None:
                user = create_user(db, username, role, password)
            else:
                # The host's secret store is the source of truth, so changing it there rotates the password.
                user.password_hash = hash_password(password)
            db.merge(Membership(user_id=user.id, organisation_id=org.id))
        db.commit()
    print("Hosted demo is ready")


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.manage")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("migrate")
    sub.add_parser("seed")
    sub.add_parser("seed-demo")
    sub.add_parser("hosted-start", help="migrate, create demo users and the synthetic workspace, then exit")
    sub.add_parser("feeds-sync").add_argument("names", nargs="*", choices=[*feeds.SOURCES, []])
    evaluate = sub.add_parser("evaluate")
    evaluate.add_argument("--output", type=Path)
    user = sub.add_parser("create-user")
    user.add_argument("username")
    user.add_argument("role", choices=sorted(ROLES))
    sub.add_parser("backup").add_argument("target", type=Path)
    sub.add_parser("restore").add_argument("source", type=Path)
    args = parser.parse_args()

    if args.command == "migrate":
        migrate()
        print("Database is up to date")
    elif args.command == "backup":
        copy_database(_sqlite_path(), args.target)
        print(f"Backup written to {args.target}")
    elif args.command == "evaluate":
        from .intel.evaluate import run

        report = json.dumps(run(), indent=2)
        if args.output:
            args.output.write_text(report + "\n", encoding="utf-8", newline="\n")
        print(report)
    elif args.command == "hosted-start":
        hosted_start()
    elif args.command == "seed-demo":
        with SessionLocal() as db:
            org = seed_demo(db)
            for user_id in db.scalars(select(User.id)):
                db.merge(Membership(user_id=user_id, organisation_id=org.id))
            audit(
                db, actor="local-cli", action="demo.seeded", object_type="organisation", object_id=org.id,
                organisation_id=org.id, summary="Synthetic demo is ready",
            )  # fmt: skip
            db.commit()
        print("Synthetic Demo workspace is ready")
    elif args.command == "feeds-sync":
        with SessionLocal() as db:
            detected = set(db.scalars(select(TechnologyFingerprint.product)))
            cpes = [CATALOGUE[p][0][0] for p in sorted(detected & CATALOGUE.keys())]
            feeds.sync(db, args.names or list(feeds.SOURCES), cpes, print)
            for org_id in db.scalars(select(Organisation.id)):
                refresh(db, org_id)
            audit(
                db, actor="local-cli", action="feed.synced", object_type="feed", object_id="all",
                summary=f"Sources: {', '.join(args.names or feeds.SOURCES)}",
            )  # fmt: skip
            db.commit()
    elif args.command == "restore":
        # Validate the backup in a side file first, so a corrupt one cannot damage the live database.
        live = _sqlite_path()
        staged = live.with_suffix(".restoring")
        copy_database(args.source, staged)
        copy_database(staged, live)
        staged.unlink()
        print(f"Restored from {args.source}")
    else:
        with SessionLocal() as db:
            username, role = ("admin", "platform_admin") if args.command == "seed" else (args.username, args.role)
            if args.command == "seed":
                seed(db)
            if args.command == "create-user" or not db.scalar(select(User.id).limit(1)):
                supplied = os.environ.get("KAV_NEW_PASSWORD")
                password = supplied or secrets.token_urlsafe(15)
                try:
                    create_user(db, username, role, password)
                except ValueError as exc:
                    sys.exit(str(exc))
                print(f"Created {username} ({role})")
                if not supplied:
                    print(f"One-time password, shown only now: {password}")
            db.commit()
        print("Done")


if __name__ == "__main__":
    main()
