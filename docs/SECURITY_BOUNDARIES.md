# Security boundaries

## Never

- Contact a bank, vendor or any other third party without written approval for the exact target and method. A public address is not approval.
- Work around a block: no proxy rotation, changed identity or retry after a 403 or 429.
- Test exploits, guess credentials or send state-changing requests.
- Store or show stolen credentials or customer data.
- Let a model, a page or an imported file change scope, limits or permissions.
- Send bank data to a hosted AI service or put it in this repository.

## How the code enforces this

| Rule | Where |
|---|---|
| Deny by default; check scope, host, port, path, method, category and address before every request and redirect | `backend/app/scope_guard.py` |
| Connect only to the address that was checked; ignore system proxies | `backend/app/discovery/client.py` |
| Refuse every scope type except the lab | `AUTHORISED_ASSESSMENT_AVAILABLE = False` and the `ScopeIn` schema |
| Lab targets must be loopback or private addresses; metadata and link-local addresses are always blocked | `is_lab_address`, `check_address` |
| Re-read stop buttons, approval dates and kill switches before every request | `GuardedClient.checkpoint` |
| Stop on the first 403 or 429, five server errors, three connection failures or three slow replies in a row | `GuardedClient._send` |
| No automatic restart of any stopped job | `backend/app/worker.py` |
| Redact before storing; show collected content as text only | `backend/app/redaction.py`, React escaping, Content Security Policy |
| Public-source and lab records live in separate workspaces | `backend/app/importers.py` |

## Data labels

| Label | Meaning |
|---|---|
| Local lab | Seen by a scan of the self-hosted lab |
| Public source | Taken from a public document; never contacted |
| Simulated | Invented for tests or demonstrations |
| Live authorised | Reserved. Nothing can produce it in this release |

## Changing these rules

Enabling assessment outside the lab needs the approval workflow (P3-J), a security review and the owner's written decision. Flipping the constant alone is not enough, and tests fail if the rules weaken.
