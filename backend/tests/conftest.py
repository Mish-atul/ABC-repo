import os
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Configure an isolated database before any application module is imported.
_TMP = Path(tempfile.mkdtemp(prefix="kavachsetu-tests-"))
# Set KAV_TEST_DATABASE_URL to run the same suite on an empty PostgreSQL database.
os.environ["KAV_DATABASE_URL"] = os.environ.get("KAV_TEST_DATABASE_URL") or f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["KAV_LOG_LEVEL"] = "ERROR"
os.environ["KAV_LOGIN_MAX_FAILURES"] = "5"
os.environ["KAV_REQUEST_TIMEOUT_SECONDS"] = "2"
os.environ["KAV_LATENCY_STOP_SECONDS"] = "0.5"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app import manage
from app.db import SessionLocal, engine
from app.main import app
from app.models import Base, Membership, Organisation, Scope, User

PASSWORD = "correct-horse-battery"
ROLE_NAMES = {
    "admin": "platform_admin",
    "analyst": "security_analyst",
    "exec": "executive_reader",
    "auditor": "auditor",
}


@pytest.fixture(scope="session", autouse=True)
def schema():
    manage.migrate()
    yield
    engine.dispose()


@pytest.fixture(autouse=True)
def clean(schema):
    yield
    if engine.dialect.name == "postgresql":
        with engine.begin() as conn:
            tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
            conn.execute(text(f"TRUNCATE {tables} CASCADE"))
        return
    with engine.begin() as conn:
        conn.execute(text("PRAGMA foreign_keys=OFF"))
        # The append-only triggers are real; tests lift them only to reset state.
        triggers = conn.execute(text("SELECT name, sql FROM sqlite_master WHERE type='trigger'")).all()
        for name, _ in triggers:
            conn.execute(text(f"DROP TRIGGER {name}"))
        for table in reversed(Base.metadata.sorted_tables):
            conn.execute(table.delete())
        for _, sql in triggers:
            conn.execute(text(sql))


@pytest.fixture
def db():
    with SessionLocal() as session:
        yield session


class World:
    """Seeded workspaces, users and the lab scope."""

    def __init__(self, db):
        manage.seed(db)
        for name, role in ROLE_NAMES.items():
            manage.create_user(db, name, role, PASSWORD)
        db.commit()
        self.lab = db.scalar(select(Organisation).where(Organisation.name == manage.LAB_NAME))
        self.seed = db.scalar(select(Organisation).where(Organisation.name == manage.SEED_NAME))
        self.scope = db.scalar(select(Scope))


@pytest.fixture
def world(db):
    return World(db)


class Api:
    def __init__(self, username):
        self.client = TestClient(app)
        reply = self.client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
        assert reply.status_code == 200, reply.text
        self.csrf = reply.json()["csrf_token"]

    def get(self, path, **kw):
        return self.client.get("/api/v1" + path, **kw)

    def post(self, path, json=None, **kw):
        headers = {"X-CSRF-Token": self.csrf} | kw.pop("headers", {})
        return self.client.post("/api/v1" + path, json=json, headers=headers, **kw)


@pytest.fixture
def login(world):
    return Api


@pytest.fixture
def outsider(world, db):
    """An analyst with no membership in the lab workspace."""
    user = manage.create_user(db, "outsider", "security_analyst", PASSWORD)
    db.delete(db.get(Membership, (user.id, world.lab.id)))
    db.commit()
    return Api("outsider")


INDEX = """<html><head><title>Fixture Shop</title>
<script src="//cdn.example.test/ajax/libs/jquery/3.7.1/jquery.min.js"></script></head>
<body><app-root></app-root><a href="/about">About</a><a href="/private/x">No</a>
<a href="https://partner.example.test/login">Partner</a><a href="/users/17?token=abc123secret">User</a>
<form method="post" action="/api/login"><input name="email"><input name="password"></form>
<script src="/app.js"></script></body></html>"""
APP_JS = 'fetch("/api/v1/items"); fetch(`/rest/orders/${id}/lines`); go("/api/ghost"); x="/api/secure";'


class Site:
    """A controllable local target. `routes` maps a path to (status, headers, body) or a callable."""

    def __init__(self):
        self.hits: list[str] = []
        self.hosts: list[str] = []
        self.routes = {
            "/": (200, {"Content-Type": "text/html", "Server": "nginx/1.25.3"}, INDEX),
            "/robots.txt": (200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /private"),
            "/about": (200, {"Content-Type": "text/html"}, "<title>About</title>"),
            "/users/17": (200, {"Content-Type": "application/json"}, '{"password": "hunter2hunter2"}'),
            "/app.js": (200, {"Content-Type": "application/javascript"}, APP_JS),
            "/api/v1/items": (200, {"Content-Type": "application/json"}, "[]"),
            "/api/secure": (401, {"Content-Type": "application/json"}, "{}"),
        }
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                site.hits.append(self.path)
                site.hosts.append(self.headers["Host"])
                route = site.routes.get(self.path.split("?")[0])
                if callable(route):
                    route = route()
                # Like a single-page app, unknown paths return the index page with 200.
                status, headers, body = route or site.routes["/"]
                data = body.encode() if isinstance(body, str) else body
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def slow(self, seconds):
        def reply():
            time.sleep(seconds)
            return (200, {"Content-Type": "text/html"}, f"<title>{time.monotonic()}</title>")

        return reply


@pytest.fixture
def site():
    target = Site()
    yield target
    target.server.shutdown()
    target.server.server_close()


@pytest.fixture
def target(world, site, db):
    """The lab scope pointed at the local fixture site."""
    scope = db.get(Scope, world.scope.id)
    scope.ports, scope.min_delay_ms = [site.port], 20
    db.commit()
    return scope


__all__ = ["User"]
