"""Start an isolated stack for browser tests: fresh database, API on 8010 and a worker."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
PY = str(BACKEND / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
os.environ |= {"KAV_DATABASE_URL": "sqlite:///./var/e2e.db", "KAV_NEW_PASSWORD": "e2e-only-password", "KAV_LOG_LEVEL": "WARNING"}

for leftover in (ROOT / "var").glob("e2e.db*"):
    leftover.unlink()
users = [["create-user", "analyst", "security_analyst"], ["create-user", "exec", "executive_reader"]]
for args in [["migrate"], ["seed"], *users, ["seed-demo"]]:
    subprocess.run([PY, "-m", "app.manage", *args], cwd=BACKEND, check=True)
worker = subprocess.Popen([PY, "-m", "app.worker"], cwd=BACKEND)
try:
    api = [PY, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8010", "--no-access-log"]
    sys.exit(subprocess.run(api, cwd=BACKEND).returncode)
finally:
    worker.terminate()
