"""Run the hosted image locally with PostgreSQL and test it the way a public demo is used and abused.

    python scripts/hosted_check.py            # builds nothing; needs the image kavachsetu:local
    python scripts/hosted_check.py --url URL --viewer-password ...   # smoke test of a deployed copy
"""

import argparse
import http.cookiejar
import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

NET, DB, APP = "kav-hosted-check", "kav-hosted-db", "kav-hosted-app"
results: list[tuple[str, bool]] = []


def check(name: str, ok: bool) -> None:
    results.append((name, ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}", flush=True)


def docker(*args: str, ok: bool = True) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if ok and done.returncode:
        sys.exit(done.stderr)
    return done.stdout + done.stderr


class Client:
    def __init__(self, url: str) -> None:
        self.url, self.csrf = url.rstrip("/"), ""
        self.jar = http.cookiejar.CookieJar()
        # The session cookie is Secure. Locally there is no TLS, so the policy is told to treat loopback as secure.
        policy = http.cookiejar.DefaultCookiePolicy(secure_protocols=("https", "wss", "http"))
        self.jar.set_policy(policy)
        self.open = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar)).open

    def call(self, path: str, body: object = None, headers: dict[str, str] | None = None) -> tuple[int, str, dict]:
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.url + path, data, {"X-CSRF-Token": self.csrf, **(headers or {})})
        if data:
            request.add_header("Content-Type", "application/json")
        try:
            with self.open(request, timeout=90) as reply:
                return reply.status, reply.read().decode(), dict(reply.headers)
        except urllib.error.HTTPError as error:
            try:
                return error.code, error.read().decode(), dict(error.headers)
            except OSError:  # the server may hang up after refusing a large body
                return error.code, "", {}
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            return 0, "", {}

    def login(self, user: str, password: str) -> int:
        status, text, _ = self.call("/api/v1/auth/login", {"username": user, "password": password})
        if status == 200:
            self.csrf = json.loads(text)["csrf_token"]
        return status


def wait(client: Client, seconds: int = 120) -> bool:
    for _ in range(seconds):
        if client.call("/api/v1/health")[0] == 200:
            return True
        time.sleep(1)
    return False


def smoke(url: str, viewer: str, admin: str | None) -> None:
    """Safe against a live deployment: reads only, plus requests that must be refused."""
    v = Client(url)
    check("becomes healthy", wait(v))
    status, page, headers = v.call("/")
    check("serves the interface", status == 200 and 'id="root"' in page)
    low = {k.lower(): val for k, val in headers.items()}
    check("sends security headers", "max-age" in low.get("strict-transport-security", "") and "content-security-policy" in low)
    check("allows no other origin", "access-control-allow-origin" not in v.call("/api/v1/health", headers={"Origin": "https://evil.example"})[2])
    check("hides the API schema", '"openapi"' not in v.call("/api/openapi.json")[1])
    check("refuses data without a session", v.call("/api/v1/organisations")[0] == 401)
    check("rejects a wrong password", v.login("viewer", "wrong-password-1") == 401)
    check("accepts the viewer", v.login("viewer", viewer) == 200)
    orgs = json.loads(v.call("/api/v1/organisations")[1])
    check("holds only the synthetic workspace", [o["data_mode"] for o in orgs] == ["SYNTHETIC"])
    base = f"/api/v1/organisations/{orgs[0]['id']}"
    for path in ("overview", "assets", "endpoints", "findings", "third-parties", "indicators", "graph", "choke-points", "services"):
        check(f"viewer can read {path}", v.call(f"{base}/{path}")[0] == 200)
    health = json.loads(v.call("/api/v1/system-health")[1])
    check("names its environment and release", health["hosted"] and health["environment"] != "LOCAL" and bool(health["release"]))
    for path, body in ((f"{base}/scans", {"scope_id": "x", "profile": "LAB_ACTIVE_TEST"}), (f"{base}/imports/seed", {}), (f"{base}/scopes", {})):
        check(f"viewer cannot post to {path.rsplit('/', 1)[1]}", v.call(path, body)[0] == 403)
    if admin:
        a = Client(url)
        check("accepts the administrator", a.login("admin", admin) == 200)
        scopes = json.loads(a.call(f"{base}/scopes")[1])
        check("has no scan scope", scopes == [])
        check("refuses an oversized body", a.call(f"{base}/imports/seed", {"x": "a" * 2_100_000})[0] in (0, 413))


def local() -> None:
    admin, viewer, dbpass = (secrets.token_urlsafe(18) for _ in range(3))
    for name in (APP, DB):
        docker("rm", "-f", name, ok=False)
    docker("network", "create", NET, ok=False)
    base = ["-e", "KAV_ENVIRONMENT=free-demo", "-e", f"KAV_ADMIN_PASSWORD={admin}", "-e", f"KAV_VIEWER_PASSWORD={viewer}"]
    url = f"postgresql+psycopg://postgres:{dbpass}@{DB}:5432/postgres"
    good = [*base, "-e", "KAV_COOKIE_SECURE=true", "-e", f"KAV_DATABASE_URL={url}", "-e", "KAV_RELEASE=local-check"]

    def refused(label: str, env: list[str]) -> None:
        text = docker("run", "--rm", *env, "kavachsetu:local", "python", "-m", "app.manage", "hosted-start", ok=False)
        leaked = any(s in text for s in (admin, viewer, dbpass))
        check(f"refuses to start: {label}", "Hosted demo is ready" not in text and "Traceback" not in text and not leaked)

    try:
        refused("insecure cookies", [*base, "-e", f"KAV_DATABASE_URL={url}"])
        refused("no database", [*base, "-e", "KAV_COOKIE_SECURE=true"])
        refused("a model address", [*good, "-e", "KAV_MODEL_PROVIDER=ollama"])
        refused("unknown environment", [*good, "-e", "KAV_ENVIRONMENT=production"])
        refused("a weak password", [*good, "-e", "KAV_VIEWER_PASSWORD=short"])
        docker("run", "-d", "--name", DB, "--network", NET, "-e", f"POSTGRES_PASSWORD={dbpass}", "postgres:16-alpine")
        time.sleep(6)
        run = ["run", "-d", "--name", APP, "--network", NET, "-p", "127.0.0.1:8020:10000", "-e", "PORT=10000"]
        run += ["--memory", "512m", "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", *good, "kavachsetu:local"]  # noqa: S108
        docker(*run)
        started = time.monotonic()
        smoke("http://127.0.0.1:8020", viewer, admin)
        print(f"      first start and checks took {time.monotonic() - started:.0f} s")
        print("      memory:", docker("stats", "--no-stream", "--format", "{{.MemUsage}}", APP).strip())
        check("runs without root", docker("exec", APP, "id", "-u").strip() == "10001")
        files = docker("exec", APP, "sh", "-c", "ls -a /srv /srv/backend")
        check("image has no secrets, tests or local data", not any(x in files for x in (".env", "tests", ".db", ".git")))

        c = Client("http://127.0.0.1:8020")
        c.login("viewer", viewer)
        org = json.loads(c.call("/api/v1/organisations")[1])[0]["id"]
        before = json.loads(c.call(f"/api/v1/organisations/{org}/findings")[1])["total"]
        docker("restart", APP)
        check("recovers after a restart (cold start)", wait(c))
        after = json.loads(c.call(f"/api/v1/organisations/{org}/findings")[1])
        check("data and sessions survive a restart", after.get("total") == before > 0)
        docker("stop", DB)
        status, text, _ = c.call(f"/api/v1/organisations/{org}/findings")
        check("a database outage gives a clear 503", status == 503 and "DATABASE_UNAVAILABLE" in text and dbpass not in text)
        check("health turns red during the outage", c.call("/api/v1/health")[0] == 503)
        docker("start", DB)
        check("recovers when the database returns", wait(c, 60))
        logs = docker("logs", APP)
        check("logs contain no password", not any(s in logs for s in (admin, viewer, dbpass)))
    finally:
        for name in (APP, DB):
            docker("rm", "-f", name, ok=False)
        docker("network", "rm", NET, ok=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--url")
    parser.add_argument("--viewer-password")
    args = parser.parse_args()
    if args.url:
        smoke(args.url, args.viewer_password, None)
    else:
        local()
    failed = [name for name, ok in results if not ok]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
    sys.exit(bool(failed))
