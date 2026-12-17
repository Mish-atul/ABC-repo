# Test results

Run on 17 December 2026 by the coding agent (Claude Opus 5.5).

**Machine:** Windows 11, Intel i7-10610U, 16 GB. Python 3.12.7, Node 24.20, Docker 29.8.2, Chrome. This is not the target MacBook Air M1.
**Data:** a local fixture website, Juice Shop v20.5.0 on loopback, and one public-record file. No bank or vendor system was contacted.

## Phases 2 and 3

| Suite | Result |
|---|---|
| Backend on SQLite (intelligence, graph, schedule, DNS, reports added) | 258 passed before the final hardening tests; those 10 passed separately |
| Backend on PostgreSQL 16 | 256 of 258 passed; the two failures were test assumptions, corrected but not rerun on PostgreSQL |
| Browser | 34 passed, every screen at eight sizes |
| Hosted container with PostgreSQL (`scripts/hosted_check.py`) | 38 checks passed, 96 MB |
| AWS instance layout, emulated locally | Passed, 78 MB |
| Live download of NVD, KEV, EPSS and Debian data | Passed |

After eight layout fixes the browser suite was run again. The soak run and the full model benchmark are still open. A 12-record trial of `qwen2.5:1.5b` took a median of 12 seconds per remark on this PC, and the checks rejected 5 of 12 drafts, so the template matters.

## Phase 1 summary

| Suite | Command | Result |
|---|---|---|
| Clean clone, full setup | `setup` | Pass, 71 s |
| Lint, format, types, secret scan | `quality` | Pass |
| Backend unit, security, pipeline, API and operations | `test` | 163 passed |
| Lab ground truth | `test-lab` | 2 passed |
| Interface components | `test` | 7 passed |
| Browser workflows, layout and accessibility | `e2e` | 25 passed |
| Quality gate in CI on Linux, macOS (Apple Silicon) and Windows | [run 50013440935](https://github.com/Mish-atul/ABC-repo/actions/runs/50013440935) | Pass |
| Known vulnerabilities in dependencies | `pip-audit`, `npm audit` | None found |

## What each level covers

- **Unit:** host and URL parsing, redaction, fingerprints, environment rules, parsers, diff, CSV.
- **ScopeGuard:** allow and deny cases for hosts, ports, paths, addresses, dates, windows, kill switches and metadata addresses.
- **Pipeline, over real sockets:** blocks, server errors, latency, redirects, DNS rebinding, budgets, pause, stop, oversized content, worker crash, repeated absence.
- **API:** every route without a session, the role matrix, workspace isolation, unsafe scopes, idempotency, imports, exports, audit immutability.
- **Operations:** migrations up and down, backup, restore, corrupt backup, bad configuration.
- **Browser:** full workflows on the real API, worker and lab; API outage; expired session; keyboard-only use; every screen at eight sizes.

## Lab accuracy

One scan sent 50 requests in about 3 seconds. All nine known routes in the ground-truth list were found with the right basis, and 27 of 41 inferred routes answered. The other 14 returned a server error to a bare GET, so they stay inferred. Express was detected as the range `^4.22.1` and Angular with no version, which is what the lab reveals.

This list is small and was made from the same lab. It shows that nothing regressed; it is not a recall figure for real systems.

## Resource use

| Measure | Value |
|---|---|
| API and worker, idle | 162 MB (plus 21 MB for the launcher) |
| API and worker, peak during a lab scan | 172 MB |
| Juice Shop container | 113 MB, capped at 512 MB |
| Overview API, 100 calls | 10 ms median, 16 ms at p95 |
| Asset, endpoint and evidence lists, 100 calls each | 7 to 8 ms median, 8 to 9 ms at p95 |

The inventory was small (4 assets, 43 endpoints). Larger data sets have not been measured.

## Defects found by these tests and fixed

| Defect | Found by | Fix |
|---|---|---|
| A paused scan locked the database, so it could not be resumed or stopped | Pause test | Commit before waiting |
| `.dev` and `.test` domains were labelled Development or Testing | Unit test | Ignore the top-level domain |
| Confirmed routes were counted twice | First lab scan | Promote the existing row |
| Assets looked "active" after being seen twice in one scan | Code review | Compare by job |
| Closing a dialog lost keyboard focus | Keyboard test | Close natively before removal |
| Invisible sort buttons stayed in the tab order on phones | Covered-control check | Separate phone sort control |
| Mode banner sat outside any page landmark; links in text relied on colour | axe | Moved into the header; underlined |
| Menu button showed on desktop; dialog text touched the edge; permitted scopes showed a neutral dash; short URLs split across lines | Looking at screenshots | Fixed, with checks added |

Two early browser-test failures were mistakes in the tests themselves (an ambiguous link name, and typing before the page was ready).

## Lab isolation

`docker inspect` shows the port bound to 127.0.0.1 only, no mounts and all capabilities dropped. After `lab-down`, the container and network were gone and port 3000 was closed.

## Not tested

MacBook Air M1 memory, PostgreSQL, Safari and Firefox, screen readers, a human analyst walkthrough, long soak runs, a full disk, and data sets larger than the lab.
