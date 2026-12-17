# How findings, risk and paths are produced

Everything on this page is ordinary code. No model takes part in a decision.

## Vulnerability data

| Source | Used for | Refreshed by |
|---|---|---|
| NVD API 2.0 | Affected versions, CVSS | `python -m app.manage feeds-sync` or a file upload |
| CISA KEV | Known exploitation elsewhere | same |
| FIRST EPSS | Likelihood of use across the internet | same |
| Debian security tracker | Backported fixes | same |

`feeds-sync` contacts only those four addresses, and asks NVD only about products in the inventory. A failed download keeps the older data and is shown as failed. Data older than seven days is marked stale. A real sync on 17 December 2026 stored 3,347 CVEs and 4,744 Debian fixes in 75 seconds, using about 625 MB of memory while reading the Debian file.

Ubuntu and Red Hat trackers are not imported. Findings on those systems say that the advisory is missing and ask for verification.

## Does a CVE apply?

1. **Judge** compares the detected version with the affected ranges.
2. **Skeptic** looks for reasons to doubt it: rejected or disputed records, conflicting versions, old observations, a missing platform, and distribution fixes. It can lower the result, never raise it.
3. **Validator** refuses any result without stored evidence.

| Result | Meaning |
|---|---|
| Applies, evidence supports it | Strong or independent evidence and no open question |
| Likely applies | In range, from one banner or file name |
| Needs verification | Something important is unknown; the finding says what |
| Does not apply | Evidence rules it out; the reason is kept |
| Rejected | The CVE record itself was withdrawn |

A lower package number in another Debian release proves nothing, because each release gets its own fix. Libraries loaded from npm or a CDN are not treated as Debian packages.

## Measured accuracy

On 24 labelled cases (56 product and CVE pairs) built from recorded NVD and Debian data:

| | Banner only | This engine |
|---|---|---|
| Precision | 0.885 | 1.000 |
| Recall | 1.000 | 0.783 |
| F1 | 0.939 | 0.878 |
| False positives | 3 | 0 |
| True flaws sent to a person instead of asserted | 0 | 5 |
| True flaws missed outright | 0 | 0 |

The engine trades automatic recall for precision: it asks for a check where a banner cannot settle the question. The set is small, and two rules were corrected after looking at it, so these numbers are optimistic. They say nothing about real networks. Details: [cve-evaluation.json](evidence/cve-evaluation.json).

## Risk

`score = 30 severity + 25 exploitation + 20 asset criticality + 15 exposure + 10 dependency`, each from 0 to 1. The weights in [config/risk.json](../config/risk.json) are assumptions for a security owner to review. Missing inputs use a stated neutral value and are listed. Confidence does not lower the score; uncertain high scores go to the "Validate first" queue.

## Third parties and threats

Providers come from host names, matched to a fixed list in `intel/correlate.py`. The match names a technical service, not a contract, until someone confirms it.

Indicators come from imported JSON or a MISP event. Matching is exact, plus a look-alike check for owned domains: the same name elsewhere, swapped characters, or one edit. A match on shared hosting is marked low confidence. URLhaus now needs a personal key, so it is not downloaded automatically.

## Paths and choke points

A path starts at an asset with an open finding, follows recorded dependencies and ends at a business service. Its weight is the finding's risk times the confidence of each step times the service's criticality. ChokePoint reports the share of weight through each asset, a greedy fix order and the smallest set of assets that cuts every path. The minimum cut was checked against brute force on 25 random graphs.

Paths are modelled. No path was tested, and steps are not really independent.
