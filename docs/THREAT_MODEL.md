# Threat model

Scope: the local release. A new model is needed before the free demo and again before AWS.

**Assets to protect:** systems outside the approved scope, the audit trail, stored evidence, user sessions and the developer's machine.

**Trust boundaries:** browser to API, API to database, worker to target, and any collected or imported content entering the system.

| Threat | Mitigation | Tested by |
|---|---|---|
| A user widens a scan by editing the request | Jobs take a scope ID and profile only; extra fields are rejected | `test_request_body_cannot_widen_a_scan` |
| Lookalike hosts, encoded hosts, numeric addresses | Strict parsing and label-boundary matching | `test_scope_guard.py`, `test_units.py` |
| Redirect to another host or to cloud metadata | Every hop is checked again | `test_redirects_are_rechecked` |
| DNS rebinding | Connection pinned to the checked address | `test_dns_rebinding_cannot_move_a_request` |
| Scan overloads or ignores a struggling target | Budgets, pacing, one request at a time, circuit breakers | `test_scanner.py` |
| Hostile page content runs in the analyst's browser | Text-only rendering, CSP without inline scripts | Component test, `test_errors_headers_and_health` |
| Oversized or malformed responses | Size and time limits, tolerant decoding | `test_oversized_and_hostile_content` |
| Secrets stored in evidence, notes or logs | Redaction before storage and in the log formatter | `test_secrets_never_reach_the_database` |
| Password guessing | Argon2id, throttling by account and address, uniform errors | `test_login_*` |
| Cross-site request forgery | SameSite=Strict cookie and a CSRF token | `test_expiry_logout_and_csrf` |
| Reading another workspace | Membership checked per request; unknown and forbidden look the same | `test_workspaces_are_isolated` |
| Altered audit trail or evidence | Append-only triggers; evidence hash checked on view | `test_audit_is_append_only`, `test_evidence_access` |
| Formula injection through CSV | Risky cells are prefixed | `test_csv_blocks_formula_injection` |
| Vulnerable lab reachable from the network | Port bound to 127.0.0.1, no mounts, all capabilities dropped | Inspected, see TEST_RESULTS |

## Accepted for the local release

- **Local administrator access.** Someone who can write to the database file can remove the audit triggers. A remote, append-only log belongs to the AWS stage.
- **No TLS.** The API listens on loopback only. `KAV_COOKIE_SECURE` must be true anywhere else.
- **The evidence hash detects accidents and casual edits**, not an attacker who can recompute it.
- **Redaction is pattern-based** and can miss an unusual secret. The lab holds no real data.
- **Account lockout can be abused** to block a known username for five minutes.
