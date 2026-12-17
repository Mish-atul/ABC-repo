# KavachSetu

KavachSetu keeps an evidence-backed inventory of an organisation's external assets. It records what was seen, where, when and how sure the system is. It is local-first and defensive: it cannot scan anything outside a self-hosted lab.

**Status:** All three phases are built and tested locally. Nothing is deployed. Open items are listed in [build status](docs/BUILD_STATUS.md).

![Attack surface graph with invented demonstration data](docs/evidence/ui/1440-demo-graph.png)

## What works today

- **Lab discovery.** A worker scans a local OWASP Juice Shop and stores its web application, routes, technologies and external references.
- **ScopeGuard.** Every request is checked against an approved scope, and the connection goes to the exact IP address that was checked.
- **Stop rules.** A scan ends on the first 403 or 429, on repeated errors or slow responses, or when its budget, approval or an operator says so.
- **Evidence.** Each record links to redacted, hashed evidence.
- **Change detection.** Two complete scans are compared. A partial scan never marks an asset as missing.
- **Passive import.** Public facts with sources, Certificate Transparency exports and OpenAPI files can be imported without any network traffic.
- **Findings.** CVE matches from NVD, KEV, EPSS and Debian data, with backport checks and a reason for every result.
- **Third parties and threats.** Providers, look-alike domains and imported indicators, each with evidence.
- **Graph and ChokePoint.** Modelled paths to business services, what-if simulation and tracked fixes.
- **Monitoring.** Schedules, every 48 hours by default, that stop and wait for a person after a block.
- **Remarks.** A small local model may word an explanation. Code checks it, and an analyst must approve it.
- **Roles and audit.** There are six roles, and the database rejects edits to the audit trail.

## Set up

You need Python 3.12, Node.js 22 or later, and Docker for the lab.

```bash
python3.12 scripts/kav.py setup    # Windows: py -3.12 scripts/kav.py setup
python3.12 scripts/kav.py lab-up   # Juice Shop on 127.0.0.1:3000 only
python3.12 scripts/kav.py demo     # optional: an invented bank with findings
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

[Demo script](docs/DEMO_SCRIPT.md) · [How findings are produced](docs/INTELLIGENCE.md) · [Free deployment](docs/DEPLOYMENT_FREE.md) · [AWS deployment](docs/DEPLOYMENT_AWS.md) · [Approval form](docs/AU_PILOT_APPROVAL.md) · [Architecture](docs/ARCHITECTURE.md) · [Build status](docs/BUILD_STATUS.md) · [Requirements](docs/REQUIREMENTS_TRACEABILITY.csv) · [Test results](docs/TEST_RESULTS.md) · [Decisions](docs/DECISIONS.md) · [Security boundaries](docs/SECURITY_BOUNDARIES.md) · [Threat model](docs/THREAT_MODEL.md) · [Operations](docs/OPERATIONS.md) · [Interface rules](docs/UI_DESIGN_SYSTEM.md)
