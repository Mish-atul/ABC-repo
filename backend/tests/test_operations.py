import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import text

from app import manage
from app.config import get_settings

BACKEND = Path(__file__).parents[1]


def run(*args, **env):
    command = [sys.executable, "-m", "app.manage", *args]
    return subprocess.run(command, cwd=BACKEND, env=os.environ | env, capture_output=True, text=True)


def sqlite_url(path):
    return f"sqlite:///{path.as_posix()}"


def test_migration_from_empty_previous_and_back(tmp_path):
    from alembic import command

    config = manage.alembic_config(sqlite_url(tmp_path / "m.db"))
    command.upgrade(config, "0001")
    conn = sqlite3.connect(tmp_path / "m.db")
    conn.execute(
        "INSERT INTO organisations(id,name,description,data_mode,created_at,updated_at) VALUES(?,?,?,?,?,?)",
        ("o1", "Kept", "", "LOCAL_LAB", "2026-01-01", "2026-01-01"),
    )
    conn.commit()
    command.upgrade(config, "head")
    command.check(config)
    command.downgrade(config, "0001")
    command.upgrade(config, "head")
    assert conn.execute("SELECT name FROM organisations").fetchall() == [("Kept",)]
    conn.close()


@pytest.mark.skipif("KAV_TEST_DATABASE_URL" in os.environ, reason="PostgreSQL uses pg_dump instead")
def test_backup_restore_and_corrupt_backup(world, db, tmp_path):
    live = Path(get_settings().resolved_database_url().removeprefix("sqlite:///"))
    copy = tmp_path / "b" / "backup.db"
    manage.copy_database(live, copy)  # `db` still holds an open connection
    conn = sqlite3.connect(copy)
    for table in ("organisations", "users", "scopes", "audit_events"):
        expected = [tuple(r) for r in db.execute(text(f"SELECT * FROM {table} ORDER BY 1"))]
        assert expected and conn.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall() == expected
    conn.close()

    url = sqlite_url(tmp_path / "restored.db")
    result = run("restore", str(copy), KAV_DATABASE_URL=url)
    assert result.returncode == 0, result.stderr
    (tmp_path / "bad.db").write_bytes(b"not a database" * 500)
    broken = run("restore", str(tmp_path / "bad.db"), KAV_DATABASE_URL=url)
    assert broken.returncode == 1 and "not a valid database" in broken.stderr
    conn = sqlite3.connect(tmp_path / "restored.db")
    assert conn.execute("SELECT count(*) FROM scopes").fetchone() == (1,)
    conn.close()


def test_seed_is_idempotent_and_password_is_never_a_default(tmp_path):
    url = sqlite_url(tmp_path / "s.db")
    assert run("migrate", KAV_DATABASE_URL=url).returncode == 0
    first, second = run("seed", KAV_DATABASE_URL=url), run("seed", KAV_DATABASE_URL=url)
    assert "One-time password" in first.stdout and "password" not in second.stdout
    conn = sqlite3.connect(tmp_path / "s.db")
    assert conn.execute("SELECT count(*) FROM organisations").fetchone() == (2,)
    assert conn.execute("SELECT password_hash FROM users").fetchone()[0].startswith("$argon2id$")
    conn.close()
    weak = run("create-user", "weak", "auditor", KAV_DATABASE_URL=url, KAV_NEW_PASSWORD="short")
    assert weak.returncode == 1 and "12 characters" in weak.stderr


@pytest.mark.parametrize(
    ("name", "value"), [("KAV_ENVIRONMENT", "production"), ("KAV_SESSION_HOURS", "topsecretvalue")]
)
def test_invalid_configuration_is_clear_and_does_not_echo_values(name, value):
    result = run("migrate", **{name: value})
    assert result.returncode == 1 and name in result.stderr
    assert "Traceback" not in result.stderr and value not in result.stderr


def test_unmigrated_database_is_not_reported_healthy(tmp_path):
    code = (
        "from fastapi.testclient import TestClient; from app.main import app;"
        "r = TestClient(app).get('/api/v1/health'); print(r.status_code, r.json())"
    )
    env = os.environ | {"KAV_DATABASE_URL": sqlite_url(tmp_path / "e.db")}
    command = [sys.executable, "-c", code]
    result = subprocess.run(command, cwd=BACKEND, env=env, capture_output=True, text=True)
    assert "503 {'status': 'failed'}" in result.stdout
