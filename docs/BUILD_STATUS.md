# Build status

Last updated 17 December 2026. Package names follow the owner's three-phase build plan, which is not stored in this public repository.

**Accepted** means that every check that could run here has passed and is recorded in [TEST_RESULTS.md](TEST_RESULTS.md). **Open** lists what still has to happen; nothing is hidden behind an accepted label.

## Phase 1: foundation, safe discovery and inventory

| Package | State | Open |
|---|---|---|
| P1-A Repository baseline | Accepted on Windows; CI passes on Apple Silicon | Memory test on a MacBook Air M1 with 8 GB |
| P1-B Data model | Accepted on SQLite | PostgreSQL has not been run |
| P1-C ScopeGuard and controls | Accepted | None |
| P1-D Local lab | Accepted | None |
| P1-E Public seed import | Accepted | None |
| P1-F Discovery adapters | In progress | DNS observation adapter (CNAME, MX, NS) |
| P1-G Endpoint inventory | Accepted | None |
| P1-H Fingerprints and environment | Accepted | None |
| P1-I Interface | Automated checks pass | Human analyst walkthrough and a screen-reader pass |
| P1-J Phase 1 hardening | In progress | Evidence retention rules, soak test, disk-full test, owner sign-off |

Also open from the Phase 1 text: IP and ASN enrichment, column chooser and saved views.

Phase 1 is **not complete** until the open items are closed or waived by the project owner.

## Phase 2 and Phase 3

Not started. The interface lists the model, feeds and scheduler as "Not available" and has no screens for vulnerabilities, vendors, threat intelligence, graph, ChokePoint, risk queue or reports.

## Deployment

| Stage | State | Needs |
|---|---|---|
| Local | In progress | Phases 1 to 3 accepted |
| Free demo | Not started | Local acceptance and owner approval |
| AWS | Not started | Free demo acceptance, account preflight and owner approval |
| Assessment of real systems | Disabled in code | Written approval for exact targets and methods |

## Next

1. DNS observation adapter, tested against a local DNS fixture.
2. Evidence retention, then the remaining P1-J tests.
3. P2-A, vulnerability feed ingestion from recorded fixtures.
