# Approval needed before any real system is assessed

**State: not approved. The software refuses every target outside the local lab, and this form does not change that.**

A conversation, an email fragment or a public address is not approval. If one item is missing, work stays with public records.

| # | Item | Value | Confirmed by |
|---|---|---|---|
| 1 | Written authorisation from the responsible security, legal and technology owners | | |
| 2 | Exact domains, hosts, addresses and URL paths | | |
| 3 | Subsidiaries, vendor-hosted and third-party systems (excluded unless listed with the third party's own approval) | | |
| 4 | Permitted methods: passive, low-impact verification, or active testing | | |
| 5 | Prohibited systems and paths | | |
| 6 | Ports, protocols, request rate, concurrency and total budget | | |
| 7 | Time window and time zone | | |
| 8 | Source addresses | | |
| 9 | Emergency contact and escalation route | | |
| 10 | Stop conditions, including 403, 429, server errors and slow responses | | |
| 11 | Evidence retention, encryption, access, export and deletion | | |
| 12 | Authenticated testing (default: no) | | |
| 13 | Mobile application analysis (default: no) | | |
| 14 | Confirmation that exploit validation on production is excluded | | |
| 15 | Start and expiry dates | | |

## Work still to do after approval

1. Build the two-person approval workflow in the platform (P3-J) and have its code reviewed.
2. Enter the scope, and have the owner compare it with the signed document.
3. Run one very small canary job while the owner watches the target's health.
4. Stop at the first block or sign of strain, and report it. Never work around it.
