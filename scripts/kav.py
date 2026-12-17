"""One task runner for macOS, Linux and Windows. Run `python scripts/kav.py` to list the commands."""

import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND, FRONTEND = ROOT / "backend", ROOT / "frontend"
VENV = BACKEND / ".venv"
BIN = VENV / ("Scripts" if os.name == "nt" else "bin")
PY = str(BIN / ("python.exe" if os.name == "nt" else "python"))
NPM = shutil.which("npm") or "npm"
LAB = ["docker", "compose", "-f", str(ROOT / "lab" / "docker-compose.yml")]
PORT = "8000"


def run(*command: str, cwd: Path = ROOT) -> None:
    result = subprocess.run(command, cwd=cwd)
    if result.returncode:
        sys.exit(result.returncode)


def setup() -> None:
    """Install pinned backend and frontend dependencies, migrate, and create the first user."""
    if not VENV.exists():
        if sys.version_info[:2] != (3, 12):
            sys.exit(f"Python 3.12 is required; this is {sys.version.split()[0]}. Try: py -3.12 scripts/kav.py setup")
        run(sys.executable, "-m", "venv", str(VENV))
    run(PY, "-m", "pip", "install", "-q", "-r", "requirements.lock", cwd=BACKEND)
    run(NPM, "ci", "--no-fund", cwd=FRONTEND)
    run(NPM, "run", "build", cwd=FRONTEND)
    migrate()
    seed()


def migrate() -> None:
    """Upgrade the database to the current schema."""
    run(PY, "-m", "app.manage", "migrate", cwd=BACKEND)


def seed() -> None:
    """Create the workspaces and lab scope; prints the first admin password once."""
    run(PY, "-m", "app.manage", "seed", cwd=BACKEND)


def demo() -> None:
    """Add the Synthetic Demo workspace with invented data."""
    run(PY, "-m", "app.manage", "seed-demo", cwd=BACKEND)


def feeds() -> None:
    """Download current NVD, KEV, EPSS and Debian data (official sources only)."""
    run(PY, "-m", "app.manage", "feeds-sync", cwd=BACKEND)


def build() -> None:
    """Build the interface that the API serves."""
    run(NPM, "run", "build", cwd=FRONTEND)


def dev() -> None:
    """Run the API (which serves the built interface) and the worker until Ctrl+C."""
    commands = [
        [PY, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", PORT, "--no-access-log"],
        [PY, "-m", "app.worker"],
    ]
    children = [subprocess.Popen(c, cwd=BACKEND) for c in commands]
    print(f"KavachSetu: http://127.0.0.1:{PORT}  (Ctrl+C stops both processes)", flush=True)
    try:
        while all(c.poll() is None for c in children):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for child in children:
            if child.poll() is None and os.name != "nt":
                child.send_signal(signal.SIGINT)
        for child in children:
            try:
                child.wait(10)
            except subprocess.TimeoutExpired:
                child.kill()


def lint() -> None:
    """Formatting, lint and types for both halves."""
    run(PY, "-m", "ruff", "format", "--check", ".", cwd=BACKEND)
    run(PY, "-m", "ruff", "check", ".", cwd=BACKEND)
    run(PY, "-m", "mypy", cwd=BACKEND)
    run(NPM, "run", "typecheck", cwd=FRONTEND)


def format() -> None:
    """Apply backend formatting."""
    run(PY, "-m", "ruff", "format", ".", cwd=BACKEND)
    run(PY, "-m", "ruff", "check", "--fix", ".", cwd=BACKEND)


def test() -> None:
    """Backend and component tests. Needs no Docker and no network."""
    run(PY, "-m", "pytest", "-m", "not lab", cwd=BACKEND)
    run(NPM, "test", cwd=FRONTEND)


def test_lab() -> None:
    """Integration tests against the running Juice Shop lab."""
    run(PY, "-m", "pytest", "-m", "lab", cwd=BACKEND)


def e2e() -> None:
    """Browser tests on an isolated database. Needs the lab and Chrome or Edge."""
    build()
    run(NPM, "run", "e2e", cwd=FRONTEND)


def quality() -> None:
    """The gate: lint, types, secrets, unit, integration and component tests."""
    lint()
    secrets()
    test()
    build()


def secrets() -> None:
    """Fail if a tracked or new file looks like it contains a credential."""
    run(PY, str(ROOT / "scripts" / "secret_scan.py"))


def lab_up() -> None:
    """Start Juice Shop on 127.0.0.1:3000 only, and wait for it."""
    run(*LAB, "up", "-d")
    for _ in range(60):
        try:
            with urllib.request.urlopen("http://127.0.0.1:3000/", timeout=2) as reply:
                if reply.status == 200:
                    print("Lab is ready at http://127.0.0.1:3000 (loopback only)")
                    return
        except OSError:
            time.sleep(2)
    sys.exit("The lab did not become ready")


def lab_down() -> None:
    """Stop the lab and remove its container and network."""
    run(*LAB, "down", "--volumes")


def lab_reset() -> None:
    """Recreate the lab from its pinned image, discarding all changes."""
    lab_down()
    lab_up()


def backup() -> None:
    """Write a consistent copy of the local database to var/backups."""
    target = ROOT / "var" / "backups" / f"kavachsetu-{time.strftime('%Y%m%d-%H%M%S')}.db"
    run(PY, "-m", "app.manage", "backup", str(target), cwd=BACKEND)


def reset_local() -> None:
    """Delete the local database after confirmation. Backups are kept."""
    files = [f for f in (ROOT / "var").glob("kavachsetu.db*") if f.is_file()]
    if not files:
        print("Nothing to delete")
        return
    print("This deletes:", *files, sep="\n  ")
    if input("Type DELETE to continue: ") != "DELETE":
        sys.exit("Cancelled")
    for file in files:
        file.unlink()


COMMANDS = {
    name.replace("_", "-"): fn
    for name, fn in list(globals().items())
    if callable(fn) and getattr(fn, "__module__", "") == __name__ and fn.__doc__
}

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        for name, fn in COMMANDS.items():
            print(f"  {name:<12} {(fn.__doc__ or '').splitlines()[0]}")
        sys.exit(0 if len(sys.argv) == 1 else 2)
    COMMANDS[sys.argv[1]]()
