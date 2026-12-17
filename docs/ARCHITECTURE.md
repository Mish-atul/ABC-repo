# Architecture

```mermaid
flowchart LR
  B[Browser] -->|cookie + CSRF| A[API process]
  A --> D[(SQLite)]
  W[Worker process] --> D
  W --> G{ScopeGuard}
  G -->|allowed, pinned IP| L[Juice Shop on loopback]
  G -->|refused| D
  F[Operator's JSON file] --> A
```

The API never sends a request to a target. It validates input, checks permission and queues a job. The worker claims one job at a time and is the only process that contacts the lab.

## A scan, step by step

1. The operator opens a preview. The API shows the exact starting URLs, addresses and limits.
2. The API repeats the checks and stores a job with a frozen copy of what was approved.
3. The worker claims the job. Before each request it re-reads the job controls, the live scope and the emergency stop, then asks ScopeGuard about the exact URL.
4. The pipeline reads the start page, `robots.txt`, linked pages and scripts. Under the lab profile it also sends one GET per inferred route and tries four common specification paths.
5. Results are stored with their evidence. Repeated scans update rows instead of adding copies.
6. A snapshot is compared with the last complete scan of the same scope and profile.

## Code map

| Path | Role |
|---|---|
| `backend/app/scope_guard.py` | The only code that can approve a request |
| `backend/app/normalise.py` | Host, URL and path parsing |
| `backend/app/discovery/client.py` | Guarded HTTP client: budget, pacing, breaker, pause and stop |
| `backend/app/discovery/scanner.py` | The pipeline |
| `backend/app/discovery/parsers.py`, `fingerprint.py`, `environment.py` | Pure functions over collected text |
| `backend/app/discovery/snapshots.py` | Change detection and absence |
| `backend/app/store.py` | Idempotent writes, evidence and audit |
| `backend/app/importers.py` | Passive imports |
| `backend/app/api/` | Routes, roles and response contracts |
| `backend/app/worker.py`, `manage.py` | Worker process and admin commands |
| `frontend/src/components/` | Shared interface parts |
| `frontend/src/pages/` | One file per area |

## Data

Every record belongs to one organisation (workspace). An **asset** has **observations**, **endpoints**, **technologies** and **relationships**, and each of those points to an **evidence** row. A **scope** has **jobs**; a job has **events** and one **snapshot**. The full schema is in `backend/app/models.py`.

**Basis** says how something is known: *observed* (it answered), *documented* (a specification says so) or *inferred* (text in a script). A weaker basis never overwrites a stronger one.

## Moving to other environments

Settings come from `KAV_*` variables, and only `local` is accepted as an environment so far. The database is reached through SQLAlchemy. Scheduling, model and file-storage interfaces will be added with the features that need them.
