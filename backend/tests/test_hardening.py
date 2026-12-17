"""Hosted-environment rules and a full disk."""

import os

import pytest
from sqlalchemy import event, func, select, text
from test_api import code, org
from test_operations import run, sqlite_url

from app import worker
from app.config import get_settings
from app.db import SessionLocal, engine
from app.models import Asset, ScanJob

GOOD = {"KAV_ENVIRONMENT": "free-demo", "KAV_COOKIE_SECURE": "true"}
USERS = {"KAV_ADMIN_PASSWORD": "admin-password-1", "KAV_VIEWER_PASSWORD": "viewer-password-1"}


@pytest.mark.parametrize(
    "change",
    [
        {"KAV_COOKIE_SECURE": "false"},
        {"KAV_MODEL_PROVIDER": "ollama"},
        {"KAV_DNS_SERVER": "127.0.0.1:53"},
        {"KAV_VIEWER_PASSWORD": "short"},
        {"KAV_VIEWER_PASSWORD": "admin-password-1"},
        {"KAV_ADMIN_PASSWORD": ""},
        {"KAV_ENVIRONMENT": "local"},
    ],
)
def test_hosted_start_refuses_unsafe_settings(tmp_path, change):
    result = run("hosted-start", **GOOD | USERS | {"KAV_DATABASE_URL": sqlite_url(tmp_path / "h.db")} | change)
    assert result.returncode == 1 and "Traceback" not in result.stderr
    assert "password-1" not in result.stderr + result.stdout


def test_hosted_start_is_repeatable_and_rotates_passwords(tmp_path):
    env = GOOD | USERS | {"KAV_DATABASE_URL": sqlite_url(tmp_path / "h.db")}
    first = run("hosted-start", **env)
    assert first.returncode == 0, first.stderr
    assert run("hosted-start", **env | {"KAV_VIEWER_PASSWORD": "rotated-password"}).returncode == 0
    script = (
        "from app.api.deps import verify_password as v; from app.db import SessionLocal; from app.models import *\n"
        "from sqlalchemy import select\n"
        "with SessionLocal() as db:\n"
        "    u = db.scalar(select(User).where(User.username == 'viewer'))\n"
        "    modes = list(db.scalars(select(Organisation.data_mode)))\n"
        "    print(v(u, 'rotated-password'), v(u, 'viewer-password-1'), modes)"
    )
    import subprocess
    import sys

    from test_operations import BACKEND

    command = [sys.executable, "-c", script]
    done = subprocess.run(command, cwd=BACKEND, env=os.environ | env, capture_output=True, text=True)
    assert done.stdout.strip() == "True False ['SYNTHETIC']", done.stderr


def test_hosted_copy_cannot_scan(world, login, target, site, monkeypatch, db):
    admin = login("admin")
    monkeypatch.setattr(get_settings(), "environment", "aws-demo")
    body = {"scope_id": target.id, "profile": "LAB_ACTIVE_TEST"}
    assert code(admin.post(org(world, "/scans"), body)) == "HOSTED_ENVIRONMENT"
    db.add(
        ScanJob(organisation_id=target.organisation_id, scope_id=target.id, profile="LAB_ACTIVE_TEST", requested_by="x")
    )
    db.commit()
    assert worker.process_one(db).stop_reason.startswith("HOSTED_ENVIRONMENT") and site.hits == []
    reply = admin.client.get("/api/v1/health")
    assert "max-age" in reply.headers["strict-transport-security"] and reply.headers["x-robots-tag"] == "noindex"


@pytest.mark.skipif(engine.dialect.name != "sqlite", reason="limits the size of a SQLite file")
def test_full_disk_fails_safely_and_recovers(world, target, site, db, login):
    """SQLite raises the same error for its page limit as for a full disk."""
    admin = login("admin")
    html = {"Content-Type": "text/html"}
    site.routes["/"] = (200, html, "".join(f'<a href="/big{i}">x</a>' for i in range(30)))
    site.routes |= {f"/big{i}": (200, html, f"<title>{i}</title>" + f"word{i} " * 2000) for i in range(30)}
    db.add(
        ScanJob(organisation_id=target.organisation_id, scope_id=target.id, profile="LAB_ACTIVE_TEST", requested_by="x")
    )
    db.commit()
    db.execute(text("VACUUM"))
    pages = db.scalar(text("PRAGMA page_count"))
    db.close()
    engine.dispose()

    def limit(conn, _record):
        conn.execute(f"PRAGMA max_page_count={pages + 2}")

    event.listen(engine, "connect", limit)
    try:
        with SessionLocal() as session:
            job = worker.process_one(session)
            assert job is None or job.status in ("failed", "running")
        big = {"dataset": "big", "source_class": "SIMULATED", "records": [
            {"type": "domain", "value": f"h{i}.example", "source_name": "fixture", "source_url": "fixture:x",
             "collected_on": "2026-01-01", "description": "x" * 900} for i in range(300)]}  # fmt: skip
        assert code(admin.post(org(world, "/imports/seed"), big)) == "DATABASE_UNAVAILABLE"
        assert admin.get(org(world, "/overview")).status_code == 200, "reading must keep working"
    finally:
        event.remove(engine, "connect", limit)
        engine.dispose()
    with SessionLocal() as session:
        assert session.scalar(text("PRAGMA integrity_check")) == "ok"
        assert session.scalar(select(func.count()).select_from(Asset).where(Asset.asset_type == "domain")) == 0
        for job in session.scalars(select(ScanJob).where(ScanJob.status.in_(("queued", "running")))):
            job.status = "queued"
        session.commit()
        again = worker.process_one(session)
        assert again is None or again.status == "completed"
