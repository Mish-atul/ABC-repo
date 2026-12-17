# KavachSetu

KavachSetu keeps an evidence-backed inventory of an organisation's external assets. It records what was seen, where, when and how sure the system is. It is local-first and defensive: it cannot scan anything outside a self-hosted lab.

**Status:** Phase 1 of 3 is mostly built and tested. There is no vulnerability matching, threat intelligence, attack graph, AI model or 48-hour scheduler yet. See [build status](docs/BUILD_STATUS.md).

![Overview screen with real lab data](docs/evidence/ui/1440-overview.png)

## What works today

- **Lab discovery.** A worker scans a local OWASP Juice Shop and stores its web application, routes, technologies and external references.
- **ScopeGuard.** Every request is checked against an approved scope, and the connection goes to the exact IP address that was checked.
- **Stop rules.** A scan ends on the first 403 or 429, on repeated errors or slow responses, or when its budget, approval or an operator says so.
- **Evidence.** Each record links to redacted, hashed evidence.
- **Change detection.** Two complete scans are compared. A partial scan never marks an asset as missing.
- **Passive import.** Public facts with sources, Certificate Transparency exports and OpenAPI files can be imported without any network traffic.
- **Roles and audit.** There are six roles, and the database rejects edits to the audit trail.

## Set up

You need Python 3.12, Node.js 22 or later, and Docker for the lab.

```bash
python3.12 scripts/kav.py setup    # Windows: py -3.12 scripts/kav.py setup
python3.12 scripts/kav.py lab-up   # Juice Shop on 127.0.0.1:3000 only
python3.12 scripts/kav.py dev      # http://127.0.0.1:8000
```

`setup` prints the `admin` password once. To choose your own, set `KAV_NEW_PASSWORD` (12 characters or more) before you run it.

Then sign in and open **Scope and controls**, choose **Start scan**, and follow the job. To see the public-record side, switch to the **AU Public Seed** workspace and import `data/seed-imports/au-public-seed.json`.

## Commands

Run `python3.12 scripts/kav.py` for the full list. `make <name>` does the same on macOS and Linux.

| Command | Purpose |
|---|---|
| `quality` | Lint, types, secret scan, backend and component tests, build |
| `test-lab` | Ground-truth tests against the running lab |
| `e2e` | Browser tests on a separate database; needs the lab and Chrome |
| `lab-down`, `lab-reset` | Remove or recreate the lab |
| `backup`, `reset-local` | Copy or delete the local database |

## Safety

Juice Shop is vulnerable on purpose, so keep it on loopback. Public records about a bank are not permission to contact its systems, and this release refuses to do so. Read [security boundaries](docs/SECURITY_BOUNDARIES.md) before changing anything in `backend/app/scope_guard.py` or `backend/app/discovery/client.py`.

## Documents

[Architecture](docs/ARCHITECTURE.md) · [Build status](docs/BUILD_STATUS.md) · [Requirements](docs/REQUIREMENTS_TRACEABILITY.csv) · [Test results](docs/TEST_RESULTS.md) · [Decisions](docs/DECISIONS.md) · [Security boundaries](docs/SECURITY_BOUNDARIES.md) · [Threat model](docs/THREAT_MODEL.md) · [Operations](docs/OPERATIONS.md) · [Interface rules](docs/UI_DESIGN_SYSTEM.md)
