"""CVE applicability: Judge proposes, Skeptic challenges, Validator decides. All three are plain code.

A version match alone is never called exploitable, and a banner alone is never called confirmed.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import DistroFix, Vulnerability, VulnerableProduct
from ..versions import compare_deb, in_range, range_overlaps, split_package

# Detected product -> CPE (vendor, product) pairs and Debian source packages. Products that sites load from
# npm or a CDN have no package, because the operating system does not patch them.
CATALOGUE: dict[str, tuple[list[tuple[str, str]], list[str]]] = {
    "nginx": ([("f5", "nginx"), ("nginx", "nginx")], ["nginx"]),
    "Apache HTTP Server": ([("apache", "http_server")], ["apache2"]),
    "Microsoft IIS": ([("microsoft", "internet_information_services")], []),
    "PHP": ([("php", "php")], ["php8.4", "php8.2", "php7.4", "php7.3"]),
    "OpenSSL": ([("openssl", "openssl")], ["openssl"]),
    "Express": ([("openjsf", "express"), ("expressjs", "express")], []),
    "jQuery": ([("jquery", "jquery")], []),
    "Angular": ([("angular", "angular")], []),
    "Bootstrap": ([("getbootstrap", "bootstrap")], []),
    "WordPress": ([("wordpress", "wordpress")], ["wordpress"]),
    "Drupal": ([("drupal", "drupal")], []),
}
OS_PRODUCTS = {
    "Debian": "debian",
    "Ubuntu": "ubuntu",
    "Red Hat Enterprise Linux": "rhel",
    "Windows Server": "windows",
}

STATES = (
    "applicable_evidence_supported",
    "likely_applicable",
    "needs_verification",
    "not_applicable",
    "rejected_false_positive",
)
OPEN_STATES = STATES[:3]
STALE_OBSERVATION = timedelta(days=30)


@dataclass(frozen=True)
class Fingerprint:
    """What was observed about one product on one asset."""

    product: str
    version: str
    version_status: str  # exact | range
    confidence: str
    evidence_ids: tuple[str, ...]
    conflict: bool = False
    independent_sources: int = 1
    observed_at: datetime | None = None
    operating_systems: frozenset[str] = frozenset()
    package_version: str = ""


@dataclass
class Assessment:
    cve_id: str
    state: str
    confidence: str
    reason: str
    supporting: list[str] = field(default_factory=list)
    contradicting: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    steps: list[dict[str, str]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "reason": self.reason,
            "supporting": self.supporting,
            "contradicting": self.contradicting,
            "missing": self.missing,
            "steps": self.steps,
        }


def _describe(rule: dict[str, Any]) -> str:
    if rule.get("version") not in (None, "", "*", "-"):
        return f"exactly {rule['version']}" + (f" {rule['update']}" if rule.get("update") else "")
    low = f"from {rule['start']}{'' if rule.get('start_incl') else ' (exclusive)'}" if rule.get("start") else ""
    high = f"{'up to and including' if rule.get('end_incl') else 'before'} {rule['end']}" if rule.get("end") else ""
    return " ".join(p for p in (low, high) if p) or "all versions"


def candidates(db: Session, product: str) -> list[Vulnerability]:
    pairs = CATALOGUE.get(product, ([], []))[0]
    ids: set[str] = set()
    for vendor, name in pairs:
        ids |= set(
            db.scalars(
                select(VulnerableProduct.cve_id).where(
                    VulnerableProduct.vendor == vendor, VulnerableProduct.product == name
                )
            )
        )
    return list(db.scalars(select(Vulnerability).where(Vulnerability.cve_id.in_(ids)).order_by(Vulnerability.cve_id)))


def judge(fp: Fingerprint, vuln: Vulnerability) -> Assessment:
    """Compare the observed version with the affected ranges. Says nothing about distribution fixes."""
    pairs = set(CATALOGUE.get(fp.product, ([], []))[0])
    incomparable = False
    for group in vuln.configurations:
        for position, node in enumerate(group):
            for rule in node:
                if not rule["vulnerable"] or (rule["vendor"], rule["product"]) not in pairs:
                    continue
                check = range_overlaps if fp.version_status == "range" else in_range
                verdict = check(fp.version, rule)
                if verdict is None:
                    incomparable = True
                if not verdict:
                    continue
                result = Assessment(vuln.cve_id, "likely_applicable", "Medium", "")
                result.supporting.append(f"{fp.product} {fp.version} is within the affected range: {_describe(rule)}")
                if fp.version_status == "range":
                    result.state, result.confidence = "needs_verification", "Low"
                    result.missing.append("The installed version; only a permitted range was seen")
                elif fp.confidence == "High" or fp.independent_sources > 1:
                    result.state, result.confidence = "applicable_evidence_supported", "High"
                    result.supporting.append("The version was seen by a strong rule or by independent sources")
                for other, required in enumerate(group):
                    if other != position:
                        _prerequisite(result, fp, required)
                result.steps.append({"agent": "CVE Judge", "outcome": result.state})
                return result
    state = Assessment(vuln.cve_id, "not_applicable", "Medium", "The version is outside every affected range")
    if incomparable:
        state.missing.append("Some affected versions use a numbering scheme that cannot be compared")
    state.steps.append({"agent": "CVE Judge", "outcome": state.state})
    return state


def _prerequisite(result: Assessment, fp: Fingerprint, node: list[dict[str, Any]]) -> None:
    names = sorted({f"{r['vendor']} {r['product']}".replace("_", " ") for r in node})
    wanted = {r["product"] for r in node} | {r["vendor"] for r in node}
    seen = {OS_PRODUCTS.get(os, os.lower()) for os in fp.operating_systems}
    if seen & {"windows"} and "windows" in wanted or seen & wanted:
        result.supporting.append(f"Required platform was seen: {', '.join(names)}")
    elif seen and all(r["part"] == "o" for r in node):
        result.state, result.confidence = "not_applicable", "Medium"
        result.contradicting.append(
            f"The flaw needs {', '.join(names)}, but {', '.join(sorted(fp.operating_systems))} was seen"
        )
    else:
        result.state, result.confidence = "needs_verification", "Low"
        result.missing.append(f"Whether the required platform is present: {', '.join(names)}")


def skeptic(
    db: Session, fp: Fingerprint, vuln: Vulnerability, proposal: Assessment, now: datetime, feed_stale: bool
) -> Assessment:
    """May lower or reject the proposal. It can never raise it."""
    result = proposal
    if result.state not in OPEN_STATES:
        return result
    before = result.state

    def lower(state: str, confidence: str = "Low") -> None:
        if STATES.index(state) > STATES.index(result.state):
            result.state = state
        result.confidence = confidence

    if vuln.status == "Rejected":
        result.contradicting.append("The CVE record was rejected by its source")
        lower("rejected_false_positive", "High")
    if vuln.disputed:
        result.contradicting.append("The CVE is marked as disputed")
        lower("needs_verification")
    if fp.conflict:
        result.contradicting.append("Different versions of this product were seen on the same asset")
        lower("needs_verification")
    if fp.observed_at and now - fp.observed_at > STALE_OBSERVATION:
        result.contradicting.append(f"The version was last seen on {fp.observed_at:%d %b %Y}")
        lower("needs_verification")
    if feed_stale:
        result.missing.append("Current vulnerability data; the NVD feed is stale")
        if result.confidence == "High":
            result.confidence = "Medium"
    if result.state in OPEN_STATES:
        _backport(db, fp, vuln, result, lower)
    result.steps.append(
        {
            "agent": "Skeptic",
            "outcome": result.state if result.state != before else f"{result.state} (upheld)",
        }
    )
    return result


def _backport(db: Session, fp: Fingerprint, vuln: Vulnerability, result: Assessment, lower: Any) -> None:
    """Distributions fix old versions without changing the number that a banner shows."""
    distro = next(
        (d for d in ("debian", "ubuntu", "rhel") if d in {OS_PRODUCTS.get(o) for o in fp.operating_systems}),
        "",
    )
    if not distro:
        return
    packages = CATALOGUE.get(fp.product, ([], []))[1]
    if not packages:
        return
    fixes = list(
        db.scalars(
            select(DistroFix).where(
                DistroFix.distro == distro, DistroFix.cve_id == vuln.cve_id, DistroFix.package.in_(packages)
            )
        )
    )
    if not fixes:
        result.missing.append(f"A {distro.title()} advisory for this CVE; distributions often fix without a new number")
        lower("needs_verification")
        return
    fixed = sorted({f.fixed_version for f in fixes if f.status == "resolved" and f.fixed_version})
    if fixed == ["0"]:
        result.contradicting.append(f"{distro.title()} states that its package was never affected")
        lower("not_applicable", "High")
        return
    if not fp.package_version:
        listed = ", ".join(fixed) or "none yet"
        result.missing.append(f"The installed package revision. {distro.title()} fixed this in: {listed}")
        lower("needs_verification")
        return
    # Compare only with fixes for the same upstream version: 1.18.0-6.1 says nothing about 1.22.1-9.
    upstream = split_package(fp.package_version)[0]
    same = [v for v in fixed if split_package(v)[0] == upstream]
    if any(compare_deb(fp.package_version, v) >= 0 for v in same):
        result.contradicting.append(f"Package {fp.package_version} already contains the fix ({', '.join(same)})")
        lower("not_applicable", "High")
    elif same:
        result.supporting.append(f"Package {fp.package_version} is older than the fixed package: {', '.join(same)}")
    else:
        # An older number in another release proves nothing: each release gets its own backport.
        result.missing.append(f"Whether this release was patched. Known fixes are for others: {', '.join(fixed)}")
        lower("needs_verification")


def validator(result: Assessment, fp: Fingerprint, vuln: Vulnerability, known_evidence: set[str]) -> Assessment:
    """Last gate: refuses any state that the recorded evidence does not support."""
    problems = []
    if result.state not in STATES:
        problems.append("unknown state")
    if not fp.evidence_ids or not set(fp.evidence_ids) <= known_evidence:
        problems.append("missing evidence record")
    if result.cve_id != vuln.cve_id:
        problems.append("CVE mismatch")
    if result.state == "applicable_evidence_supported" and (result.missing or result.contradicting):
        # Open questions and "supported" cannot both be true.
        result.state, result.confidence = "likely_applicable", "Medium"
    if problems:
        result.state, result.confidence = "needs_verification", "Unverified"
        result.missing += problems
    if not result.reason:
        result.reason = (result.contradicting or result.supporting or result.missing)[0]
    result.steps.append({"agent": "Validator", "outcome": result.state})
    return result


def assess(
    db: Session,
    fp: Fingerprint,
    vuln: Vulnerability,
    *,
    now: datetime,
    feed_stale: bool,
    known_evidence: set[str],
) -> Assessment:
    proposal = judge(fp, vuln)
    return validator(skeptic(db, fp, vuln, proposal, now, feed_stale), fp, vuln, known_evidence)


def severity_of(score: float | None) -> str:
    if score is None:
        return "Not scored"
    for limit, name in ((9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.1, "Low")):
        if score >= limit:
            return name
    return "Informational"


def package_version_of(raw: str) -> str:
    """Find a full distribution package version in a banner, for example PHP/7.4.3-4ubuntu2.18."""
    hit = re.search(r"/(\d[\w.+~:-]*-\d[\w.+~]*)", raw)
    return split_package(hit.group(1))[1] if hit else ""
