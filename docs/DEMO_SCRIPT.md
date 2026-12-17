# Demonstration, seven minutes

## Before

```bash
python3.12 scripts/kav.py lab-up
python3.12 scripts/kav.py demo      # adds the Synthetic Demo workspace
python3.12 scripts/kav.py dev
```

Sign in at http://127.0.0.1:8000 as `admin`.

## Part 1: a real scan of the lab (2 minutes)

1. Workspace **Local Lab**. Read the mode banner aloud: this is a vulnerable app on this machine.
2. **Scope and controls → Start scan**. Choose *Lab active test*. Show the exact target, the limits and the stop rules, then start.
3. On the job page, show the requests, the event log and "What was approved".
4. **Endpoints and APIs**: explain observed, documented and inferred. Open one evidence record and show the matching hash.
5. **Technologies**: Express is a *range* and Angular's version is *unknown*. The platform does not guess.

## Part 2: the safety boundary (1 minute)

6. **New lab scope**, host `au.bank.in`. The server refuses it.
7. Workspace **AU Public Seed**: import `data/seed-imports/au-public-seed.json`. Point to "not live verified" and to the missing scan button.

## Part 3: intelligence on invented data (4 minutes)

8. Workspace **Synthetic Demo**. Say clearly that the bank, vendors and indicators are invented. The CVE records and the calculations are real.
9. **Findings**: open `CVE-2019-11043`. Walk through why it applies, the risk table and "Exploitability: not tested".
10. **Closed and ruled out → CVE-2021-23017**: Debian already fixed this package. A banner-only scanner would report it.
11. **Draft a remark**: approve it as an analyst. If no model runs, the template appears and nothing else changes.
12. **Third parties** and **Threat intelligence**: one provider behind two services, and a look-alike domain one letter away.
13. **ChokePoint analysis → What if?** on the API gateway. Show paths before and after, and the paths that remain.
14. **Remediation**: "Verified" stays disabled until newer evidence exists.
15. **Reports → Executive summary**: show the simulated mark and the limits section.

## Do not say

- That any AU system was scanned, or that a listed CVE exists there.
- That a path or finding is exploitable.
- That the hosted demo monitors anything. Schedules run only on the local machine.
- That the accuracy figures apply to a real network.
