# Operations

Commands are run as `python3.12 scripts/kav.py <name>` (`py -3.12` on Windows).

## Start and stop

`dev` runs the API and the worker. Ctrl+C stops both. The database is migrated by `setup` or `migrate`, never at start-up.

For interface work, keep `dev` running and start `npm run dev` in `frontend`. It serves port 5173 and forwards API calls.

## Users

```bash
cd backend
.venv/bin/python -m app.manage create-user priya security_analyst   # .venv\Scripts\python on Windows
```

The password is printed once unless `KAV_NEW_PASSWORD` is set. Roles: `platform_admin`, `security_analyst`, `vulnerability_manager`, `third_party_analyst`, `executive_reader`, `auditor`. A new user joins every existing workspace.

## Stop scanning now

| Control | Who | Effect |
|---|---|---|
| Stop job | Analyst, administrator | That job ends before its next request |
| Kill switch on a scope | Administrator | Its running job ends and no new one starts |
| Emergency stop | Analyst, administrator | Every job ends in every workspace; only an administrator can release it |

Nothing restarts on its own after any of these.

## Backup and restore

`backup` writes a consistent copy to `var/backups` while the app runs. To restore, stop the app first:

```bash
cd backend
.venv/bin/python -m app.manage restore ../var/backups/<file>.db
```

A damaged backup is detected and leaves the live database untouched.

## Troubleshooting

| Symptom | Check |
|---|---|
| A job stays queued | System health: is the scan worker healthy? Is another job paused? |
| Job failed with `NO_RESPONSE` | Is the lab running? `lab-up` |
| Job stopped with `BLOCKED_403` or `BLOCKED_429` | The target refused. Review it; there is no retry by design |
| Job is "interrupted" | The worker was stopped mid-scan. Use **Run again as a new job** |
| "Build the interface" message | Run `build` |
| An error shows a correlation ID | Search for it in the audit trail or the API log |

Logs are JSON lines on standard error, with likely secrets removed.
