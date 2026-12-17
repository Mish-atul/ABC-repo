"""Run the real stack for a while and watch memory: backend/.venv python scripts/soak.py MINUTES. Needs the lab."""

import json
import sys
import time
from pathlib import Path
from subprocess import DEVNULL, Popen

import httpx
import psutil

ROOT = Path(__file__).resolve().parents[1]
PATHS = ("overview", "assets", "endpoints", "findings", "graph", "choke-points", "evidence", "third-parties", "indicators")


def main(minutes: float) -> None:
    server = Popen([sys.executable, str(ROOT / "frontend" / "e2e" / "server.py")], stdout=DEVNULL, stderr=DEVNULL)
    client = httpx.Client(base_url="http://127.0.0.1:8010/api/v1", timeout=30)
    try:
        for _ in range(60):
            try:
                if client.get("/health").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(1)
        login = client.post("/auth/login", json={"username": "admin", "password": "e2e-only-password"}).json()
        headers = {"X-CSRF-Token": login["csrf_token"]}
        orgs = {o["name"]: o["id"] for o in client.get("/organisations").json()}
        lab = orgs["Local Lab"]
        scope = client.get(f"/organisations/{lab}/scopes").json()[0]["id"]
        samples, requests, errors, scans = [], 0, 0, 0
        end, next_scan, next_sample = time.time() + minutes * 60, 0.0, time.time() + 20
        while time.time() < end:
            for org in orgs.values():
                for path in PATHS:
                    requests += 1
                    errors += client.get(f"/organisations/{org}/{path}").status_code != 200
            if time.time() > next_scan:
                body = {"scope_id": scope, "profile": "LAB_ACTIVE_TEST"}
                scans += client.post(f"/organisations/{lab}/scans", json=body, headers=headers).status_code == 201
                next_scan = time.time() + 12
            if time.time() > next_sample:
                sizes = {}
                for child in psutil.Process(server.pid).children(recursive=True):
                    line = " ".join(child.cmdline())
                    name = "api" if "uvicorn" in line else "worker" if "app.worker" in line else None
                    if name:
                        info = child.memory_info().rss / 1e6
                        sizes[name] = max(sizes.get(name, 0), round(info, 1))
                        sizes[f"{name}_files"] = child.num_handles() if hasattr(child, "num_handles") else child.num_fds()
                samples.append(sizes)
                next_sample = time.time() + 20
        report = {"minutes": minutes, "requests": requests, "errors": errors, "scans": scans}
        third = max(1, len(samples) // 3)
        for key in samples[0]:
            early = sum(s[key] for s in samples[:third]) / third
            late = sum(s[key] for s in samples[-third:]) / third
            report[key] = {"first_third": round(early, 1), "last_third": round(late, 1)}
        print(json.dumps(report, indent=2))
        grew = [k for k in samples[0] if report[k]["last_third"] > report[k]["first_third"] * 1.15 + 5]
        sys.exit(f"Growing: {grew}" if grew or errors else 0)
    finally:
        for child in psutil.Process(server.pid).children(recursive=True):
            child.kill()
        server.kill()


if __name__ == "__main__":
    main(float(sys.argv[1]) if len(sys.argv) > 1 else 5)
