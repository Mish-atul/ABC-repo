# Decisions

All dated 17 December 2026.

## Conflicts found in the build plan

| Conflict | Choice |
|---|---|
| One section sets `qwen3.5:4b` as the default model; others set a 1B to 1.5B model and forbid more than 3B on 8 GB | The small model wins. The final tag is chosen by benchmark in P2-E. |
| PostgreSQL is named the primary database, but the 8 GB profile asks for SQLite | SQLite by default, through SQLAlchemy and Alembic. PostgreSQL stays possible but is untested. |
| An exhausted request budget should "pause" a job | It stops the job. A paused job would hold the only worker, and more budget should need a new, visible decision. |
| No package may start before the last one passes, but the M1 memory test needs hardware that was not available | Work continued where it did not depend on that test. The test is listed as open, not passed. |
| A `PASSIVE_ONLY` scan profile exists, but passive work sends no traffic | Passive work is an import, not a scan. Asking to scan with that profile is refused with an explanation. |
| The plan asks for a model status and many later screens in the first interface | Only working screens appear. Missing services are listed as "Not available" on System health. |

## Technical choices

- **The connection uses the checked IP address.** ScopeGuard resolves the name, checks every answer and returns one address. The client connects to that address and sends the original host name. A second DNS answer therefore cannot redirect an approved request.
- **The database is the job queue.** One worker process claims jobs with a compare-and-set update. This avoids Redis and keeps the scanner out of the web process.
- **The worker never sleeps with a write pending.** A test found that a paused job held SQLite's write lock, which would have blocked the operator's own resume and stop buttons.
- **One route is one row.** A route found in a script has an unknown method. When the lab confirms it, the same row is promoted. The first version counted such routes twice.
- **Catch-all pages are not routes.** Single-page apps answer 200 for any path, so a response identical to the start page does not confirm a route.
- **Top-level domains are not environment signals.** A test showed that `example.dev` was being labelled Development.
- **Evidence text lives in the database**, redacted first and then cut at 8,000 characters. Full page bodies are not kept.
- **Native `<dialog>` elements** provide focus trapping and an inert background without a library.
- **Plain CSS with tokens** instead of a framework. The interface has three runtime dependencies besides React DOM.
- **The build plan is not in this repository** because the repository is public and the plan quotes account rules and stakeholder feedback.

## Dependencies

| Package | Why |
|---|---|
| fastapi, uvicorn | API and server |
| pydantic, pydantic-settings | Validation and typed settings |
| sqlalchemy, alembic | Database access and migrations |
| argon2-cffi | Password hashing |
| httpx | Guarded HTTP client with control over the target address |
| psutil | Memory figure on System health |
| react, react-dom, react-router, @tanstack/react-query | Interface, routes and server state |
| pytest, ruff, mypy, vitest, playwright, axe | Development checks only |

Versions are pinned in `backend/requirements.lock` and `frontend/package-lock.json`. Starlette's test client warns that it will move from `httpx` to `httpx2`; this affects tests only.
