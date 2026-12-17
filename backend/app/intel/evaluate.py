"""Measure CVE applicability on labelled cases built from recorded official records.

The baseline is what a banner-only scanner reports: every CVE whose upstream range contains the version.
The result describes this small synthetic set. It is not an accuracy figure for any real network.
"""

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from ..config import ROOT
from ..db import utcnow
from ..discovery.fingerprint import PageSignals, fingerprint
from ..models import Base, TechnologyFingerprint, Vulnerability
from . import feeds, matching
from .refresh import fingerprints

CASES = ROOT / "data" / "evaluation" / "cve-cases.json"
FEEDS = ROOT / "data" / "fixtures" / "feeds"


class _Asset:
    def __init__(self, packages: dict[str, str]) -> None:
        self.attributes = {"packages": packages}


def _rates(tp: int, fp: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "false_discovery_rate": round(1 - precision, 3) if tp + fp else 0.0,
    }


def run(path: Path = CASES) -> dict[str, Any]:
    cases = json.loads(path.read_text(encoding="utf-8"))["cases"]
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    now = utcnow()
    counts: dict[str, Counter[str]] = {"baseline": Counter(), "engine": Counter()}
    by_confidence: dict[str, Counter[str]] = defaultdict(Counter)
    review, mistakes, pairs = 0, [], 0
    with Session(engine) as db:
        for name, filename in (("nvd", "nvd.json"), ("kev", "kev.json"), ("debian", "debian-tracker.json")):
            feeds.ingest(db, name, (FEEDS / filename).read_text(encoding="utf-8"), filename)
        every = set(db.scalars(select(Vulnerability.cve_id)))
        for case in cases:
            rows = [
                TechnologyFingerprint(
                    asset_id="a", product=m.product, product_raw=m.raw, category=m.category, version=m.version,
                    version_status=m.version_status, rule_id=m.rule_id, confidence=m.confidence, conflict=False,
                    last_seen_at=now, evidence_id="e",
                )
                for m in fingerprint(PageSignals(headers=case["headers"], script_urls=case.get("scripts", [])))
            ]  # fmt: skip
            truth, unsettled = set(case["applicable"]), set(case.get("undetermined", []))
            if not truth | unsettled <= every:
                raise ValueError(f"{case['name']}: label without a recorded CVE")
            told: dict[str, matching.Assessment] = {}
            banner: set[str] = set()
            for fp in fingerprints(_Asset(case.get("packages", {})), rows):  # type: ignore[arg-type]
                for vuln in matching.candidates(db, fp.product):
                    if matching.judge(fp, vuln).state in matching.OPEN_STATES:
                        banner.add(vuln.cve_id)
                    result = matching.assess(db, fp, vuln, now=now, feed_stale=False, known_evidence={"e"})
                    told[vuln.cve_id] = result
            asserted = {c for c, a in told.items() if a.state in matching.OPEN_STATES[:2]}
            unsure = {c for c, a in told.items() if a.state == "needs_verification"}
            pairs += len(told)
            review += len(unsure)
            for cve in sorted(every - unsettled):
                counts["baseline"]["tp" if cve in truth else "fp"] += cve in banner
                counts["baseline"]["fn"] += cve in truth and cve not in banner
                counts["engine"]["tp" if cve in truth else "fp"] += cve in asserted
                # A true flaw sent to a person is not missed, but it is not a hit either.
                counts["engine"]["deferred"] += cve in truth and cve in unsure
                counts["engine"]["fn"] += cve in truth and cve not in asserted | unsure
                if cve in asserted:
                    by_confidence[told[cve].confidence]["right" if cve in truth else "wrong"] += 1
                wrong = cve in asserted and cve not in truth
                missed = cve in truth and cve not in asserted | unsure
                if wrong or missed:
                    mistakes.append({"case": case["name"], "cve": cve, "kind": "false positive" if wrong else "missed"})
    b, e = counts["baseline"], counts["engine"]
    return {
        "cases": len(cases),
        "cve_pairs_checked": pairs,
        "baseline_banner_only": _rates(b["tp"], b["fp"], b["fn"]),
        # Strict: a flaw that was only sent to a person counts against recall.
        "engine": _rates(e["tp"], e["fp"], e["fn"] + e["deferred"])
        | {"of_those_sent_to_a_person": e["deferred"], "missed_outright": e["fn"]},
        "sent_to_a_person": review,
        "by_confidence": {k: dict(v) for k, v in sorted(by_confidence.items())},
        "mistakes": mistakes,
        "limits": "Small synthetic set with recorded NVD and Debian data. Not an estimate for real systems.",
    }
