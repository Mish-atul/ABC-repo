# Build status

Last updated 17 December 2026. Package names follow the owner's three-phase build plan, which is not stored in this public repository.

**Accepted** means that every check that could run here has passed and is recorded in [TEST_RESULTS.md](TEST_RESULTS.md). **Open** lists what still has to happen; nothing is hidden behind an accepted label.

## Phase 1: foundation, safe discovery and inventory

| Package | State | Open |
|---|---|---|
| P1-A Repository baseline | Accepted; CI passes on Apple Silicon | Memory test on a MacBook Air M1 with 8 GB |
| P1-B Data model | Accepted on SQLite and PostgreSQL 16 | None |
| P1-C to P1-H | Accepted | None |
| P1-I Interface | Automated checks pass | Human analyst walkthrough, screen-reader pass |
| P1-J Hardening | Full-disk and hosted tests pass | Soak run, owner sign-off |

## Phase 2: intelligence

| Package | State | Open |
|---|---|---|
| P2-A Feeds | Accepted; real sync run | Ubuntu, Red Hat and OSV data |
| P2-B, P2-C Matching and false positives | Accepted on a small labelled set | A larger, independent set |
| P2-D False negatives | Measured for CVEs and lab routes | Other finding types |
| P2-E, P2-I Local model and remarks | Works with strict checks and a template fallback | Full 60-record benchmark; off by default until then |
| P2-F Embeddings | Not built, by decision: plain search is enough so far | None |
| P2-G Third parties | Accepted | None |
| P2-H Threat intelligence | Accepted for file and MISP import | Live feeds that need keys |

## Phase 3: decisions, monitoring and deployment

| Package | State | Open |
|---|---|---|
| P3-A to P3-D Graph, risk, ChokePoint, what-if, remediation | Accepted | None |
| P3-E 48-hour schedule | Accepted with a simulated clock | A real 48-hour run |
| P3-F Interface | Automated checks pass | Same human reviews as P1-I |
| P3-G Portability | Container tested locally in both hosted layouts | File-storage adapter (evidence is in the database) |
| P3-H, P3-I AWS | Template linted, layout emulated | Never applied; needs the account and approval |
| P3-J Approval workflow | Form written; every non-lab target refused in code | The workflow itself |
| P3-K Handover | Documents written | Owner acceptance |

## Deployment

| Stage | State |
|---|---|
| Free demo | Ready; waiting for owner approval and accounts |
| AWS | Prepared; only after the free demo is accepted |
| Assessment of real systems | Disabled in code |
