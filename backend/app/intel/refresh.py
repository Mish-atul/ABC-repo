"""Recompute third parties, findings, indicator matches and risk for one workspace.

Pure function of stored records: running it twice changes nothing. Analyst decisions are never overwritten;
new evidence can only reopen them, and that is recorded.
"""

from collections import defaultdict
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import utcnow
from ..models import (
    Asset,
    AssetObservation,
    BusinessService,
    Dependency,
    Evidence,
    FeedState,
    Finding,
    FindingEvent,
    IndicatorMatch,
    Notification,
    Relationship,
    ServiceMapping,
    TechnologyFingerprint,
    ThirdParty,
    ThreatIndicator,
    Vulnerability,
    new_id,
)
from ..store import audit, digest
from . import correlate, matching, risk
from .feeds import is_stale

CLOSED_REVIEW = {"false_positive", "accepted_risk", "resolved"}
LEVELS = ["Not set", "Low", "Medium", "High", "Critical"]


def refresh(db: Session, org_id: str) -> dict[str, int]:
    _third_parties(db, org_id)
    _findings(db, org_id)
    _indicators(db, org_id)
    _score(db, org_id)
    db.flush()

    def count(model: Any, *where: Any) -> int:
        return db.scalar(select(func.count()).select_from(model).where(model.organisation_id == org_id, *where)) or 0

    return {
        "third_parties": count(ThirdParty),
        "findings": count(Finding, Finding.current.is_(True), Finding.applicability.in_(matching.OPEN_STATES)),
        "indicator_matches": count(IndicatorMatch),
    }


def _assets(db: Session, org_id: str) -> list[Asset]:
    return list(db.scalars(select(Asset).where(Asset.organisation_id == org_id, Asset.merged_into_id.is_(None))))


# --- third parties ------------------------------------------------------------------------------------


def _third_parties(db: Session, org_id: str) -> None:
    assets = {a.id: a for a in _assets(db, org_id)}
    parties = {t.name: t for t in db.scalars(select(ThirdParty).where(ThirdParty.organisation_id == org_id))}
    known = {
        (d.source_asset_id, d.via_asset_id, d.kind): d
        for d in db.scalars(select(Dependency).where(Dependency.organisation_id == org_id))
    }
    for edge in db.scalars(select(Relationship).where(Relationship.organisation_id == org_id)):
        source, via = assets.get(edge.source_asset_id), assets.get(edge.target_asset_id)
        if source is None or via is None or via.asset_type not in ("external_host", "third_party"):
            continue
        if via.asset_type == "third_party":
            named = (
                via.canonical_identifier,
                str(via.attributes.get("category", "Uncategorised")),
            )
        else:
            provider = correlate.provider_of(via.canonical_identifier)
            # A plain link to another site is a reference, not a dependency.
            if edge.relationship_type == "links_to" and provider is None:
                continue
            named = provider or (via.canonical_identifier, "Uncategorised")
        party = parties.get(named[0])
        if party is None:
            party = ThirdParty(
                id=new_id(),
                organisation_id=org_id,
                name=named[0],
                category=named[1],
                confidence="Medium" if named[1] != "Uncategorised" else "Low",
                first_seen_at=edge.first_seen_at,
                last_seen_at=edge.last_seen_at,
            )
            db.add(party)
            db.flush()
            parties[named[0]] = party
        party.first_seen_at = min(party.first_seen_at, edge.first_seen_at)
        party.last_seen_at = max(party.last_seen_at, edge.last_seen_at)
        key = (source.id, via.id, edge.relationship_type)
        link = known.get(key)
        if link is None:
            link = Dependency(
                id=new_id(),
                organisation_id=org_id,
                source_asset_id=source.id,
                via_asset_id=via.id,
                third_party_id=party.id,
                kind=edge.relationship_type,
                basis=edge.basis,
                confidence=edge.confidence,
                evidence_id=edge.evidence_id,
                last_seen_at=edge.last_seen_at,
            )
            db.add(link)
            known[key] = link
        link.last_seen_at, link.evidence_id = edge.last_seen_at, edge.evidence_id
    db.flush()


# --- findings -------------------------------------------------------------------------------------------


def fingerprints(asset: Asset, rows: list[TechnologyFingerprint]) -> list[matching.Fingerprint]:
    """One fingerprint per product and version, joined with the operating system seen on the same asset."""
    latest = max((r.last_seen_at for r in rows), default=None)
    systems = frozenset(r.product for r in rows if r.category == "Operating system" and r.last_seen_at == latest)
    systems |= frozenset(r.product for r in rows if r.category == "Operating system")
    grouped: dict[tuple[str, str], list[TechnologyFingerprint]] = defaultdict(list)
    newest: dict[str, Any] = {}
    for row in rows:
        newest[row.product] = max(newest.get(row.product, row.last_seen_at), row.last_seen_at)
        if row.version_status != "version_unknown" and row.product in matching.CATALOGUE:
            grouped[row.product, row.version].append(row)
    out = []
    for (product, version), group in sorted(grouped.items()):
        seen = max(r.last_seen_at for r in group)
        # An upgrade leaves the old row behind; only what the newest sighting shows is current.
        if (newest[product] - seen).total_seconds() > 600:
            continue
        packages = [p for r in group if (p := matching.package_version_of(r.product_raw))]
        declared = asset.attributes.get("packages", {}).get(product, "")
        upstream = matching.split_package(version)[0]
        out.append(
            matching.Fingerprint(
                product=product,
                version=upstream,
                version_status=group[0].version_status,
                confidence=max((r.confidence for r in group), key=["Low", "Medium", "High"].index),
                evidence_ids=tuple(sorted({r.evidence_id for r in group})),
                conflict=any(r.conflict for r in group),
                independent_sources=len({r.rule_id for r in group}),
                observed_at=seen,
                operating_systems=systems,
                package_version=declared or (packages[0] if packages else ""),
            )
        )
    return out


def _findings(db: Session, org_id: str) -> None:
    now = utcnow()
    stale = is_stale(db.get(FeedState, "nvd"))
    evidence = set(db.scalars(select(Evidence.id).where(Evidence.organisation_id == org_id)))
    existing = {
        (f.asset_id, f.key, f.product): f for f in db.scalars(select(Finding).where(Finding.organisation_id == org_id))
    }
    seen: set[tuple[str, str, str]] = set()
    tech: dict[str, list[TechnologyFingerprint]] = defaultdict(list)
    for row in db.scalars(select(TechnologyFingerprint).where(TechnologyFingerprint.organisation_id == org_id)):
        tech[row.asset_id].append(row)
    cache: dict[str, list[Vulnerability]] = {}

    for asset in _assets(db, org_id):
        for fp in fingerprints(asset, tech[asset.id]):
            if fp.product not in cache:
                cache[fp.product] = matching.candidates(db, fp.product)
            for vuln in cache[fp.product]:
                result = matching.assess(db, fp, vuln, now=now, feed_stale=stale, known_evidence=evidence)
                key = (asset.id, vuln.cve_id, fp.product)
                # "Outside the range" is the normal case and needs no record, unless it was a finding before.
                if result.state not in matching.OPEN_STATES and not result.contradicting and key not in existing:
                    continue
                severity = matching.severity_of(vuln.cvss_score)
                seen.add(key)
                _save(
                    db,
                    existing,
                    key,
                    asset,
                    finding_type="vulnerability",
                    title=vuln.description[:500] or vuln.cve_id,
                    severity=severity,
                    applicability=result.state,
                    confidence=result.confidence,
                    detected_version=fp.package_version or fp.version,
                    assessment=result.to_json(),
                    evidence_id=fp.evidence_ids[0],
                    seen_at=fp.observed_at or now,
                    recommendation=_advice(vuln, fp, result),
                )
        latest = db.scalar(
            select(AssetObservation)
            .where(AssetObservation.asset_id == asset.id)
            .order_by(AssetObservation.observed_at.desc(), AssetObservation.id)
            .limit(1)
        )
        if latest is None or asset.asset_type == "external_host":
            continue
        for item in correlate.configuration_findings(asset.asset_type, asset.display_name, asset.attributes, now):
            key = (asset.id, item.key, "")
            seen.add(key)
            _save(
                db,
                existing,
                key,
                asset,
                finding_type="configuration",
                title=item.title,
                severity=item.severity,
                applicability="applicable_evidence_supported" if item.confidence == "High" else "likely_applicable",
                confidence=item.confidence,
                detected_version="",
                assessment={
                    "reason": item.supports,
                    "supporting": [item.supports],
                    "contradicting": [],
                    "missing": [item.limits],
                    "steps": [{"agent": "Rule", "outcome": item.key}],
                },
                evidence_id=latest.evidence_id,
                seen_at=asset.last_seen_at,
                recommendation=item.recommendation,
            )
    for key, finding in existing.items():
        if key not in seen and finding.current:
            finding.current = False
            _event(
                db,
                finding,
                "no_longer_observed",
                finding.applicability,
                "",
                "The latest evidence no longer shows this",
            )
    db.flush()


def _advice(vuln: Vulnerability, fp: matching.Fingerprint, result: matching.Assessment) -> str:
    if result.state not in matching.OPEN_STATES:
        return "No action is needed unless new evidence appears."
    if result.state == "needs_verification":
        wanted = result.missing[0] if result.missing else "the installed version"
        return f"Check on the host before patching. Still unknown: {wanted}."
    ends = {r["end"] for g in vuln.configurations for n in g for r in n if r.get("end") and not r.get("end_incl")}
    fixed = sorted(e for e in ends if e)
    text = f"Upgrade {fp.product} to a fixed version" + (f" ({', '.join(fixed[:4])} or later)." if fixed else ".")
    if vuln.kev:
        text += " CISA lists this CVE as known to be used in attacks, so treat it as urgent."
    return text


def _event(db: Session, finding: Finding, kind: str, before: str, after: str, comment: str) -> None:
    db.add(
        FindingEvent(
            finding_id=finding.id,
            actor="assessment-engine",
            kind=kind,
            before=before,
            after=after,
            comment=comment,
        )
    )


def _save(
    db: Session,
    existing: dict[tuple[str, str, str], Finding],
    key: tuple[str, str, str],
    asset: Asset,
    *,
    seen_at: Any,
    **values: Any,
) -> None:
    fingerprint = digest([values["applicability"], values["detected_version"], values["assessment"]["contradicting"]])
    finding = existing.get(key)
    if finding is None:
        finding = Finding(
            id=new_id(),
            organisation_id=asset.organisation_id,
            asset_id=asset.id,
            key=key[1],
            product=key[2],
            assessment_hash=fingerprint,
            first_seen_at=seen_at,
            last_seen_at=seen_at,
            **values,
        )
        db.add(finding)
        db.flush()
        existing[key] = finding
        _event(db, finding, "created", "", values["applicability"], values["assessment"]["reason"])
        if values["severity"] in ("Critical", "High") and values["applicability"] in matching.OPEN_STATES:
            message = f"{values['severity']} finding {key[1]} on {asset.display_name}"
            db.add(
                Notification(
                    organisation_id=asset.organisation_id,
                    kind="finding",
                    message=message,
                    link=f"/findings/{finding.id}",
                )
            )
        return
    changed = finding.assessment_hash != fingerprint
    came_back = not finding.current
    if changed or came_back:
        _event(
            db,
            finding,
            "reassessed",
            finding.applicability,
            values["applicability"],
            values["assessment"]["reason"],
        )
        worse = values["applicability"] in matching.OPEN_STATES
        if finding.review_status in CLOSED_REVIEW and worse:
            _event(
                db,
                finding,
                "reopened",
                finding.review_status,
                "reopened",
                "New evidence changed the assessment",
            )
            audit(
                db,
                actor="assessment-engine",
                actor_type="worker",
                action="finding.reopened",
                object_type="finding",
                object_id=finding.id,
                organisation_id=finding.organisation_id,
                summary=f"{finding.key} was {finding.review_status}; evidence changed",
            )
            finding.review_status = "reopened"
    for name, value in values.items():
        setattr(finding, name, value)
    finding.assessment_hash, finding.current = fingerprint, True
    finding.last_seen_at = max(finding.last_seen_at, seen_at)


# --- indicators ------------------------------------------------------------------------------------------


def _indicators(db: Session, org_id: str) -> None:
    now = utcnow()
    assets = _assets(db, org_id)
    owned = {
        a.canonical_identifier: a
        for a in assets
        if a.asset_type == "domain" and a.ownership_status in ("attributed", "candidate")
    }
    known = {
        (m.indicator_id, m.asset_id, m.method): m
        for m in db.scalars(select(IndicatorMatch).where(IndicatorMatch.organisation_id == org_id))
    }

    def add(indicator: ThreatIndicator, asset: Asset, method: str, explanation: str, confidence: str) -> None:
        if (indicator.id, asset.id, method) in known:
            return
        # A weak source cannot produce a strong match.
        order = ["Unverified", "Low", "Medium", "High"]
        level = min(confidence, indicator.confidence, key=order.index)
        db.add(
            IndicatorMatch(
                organisation_id=org_id,
                indicator_id=indicator.id,
                asset_id=asset.id,
                method=method,
                explanation=explanation,
                confidence=level,
            )
        )
        message = f"Threat indicator {indicator.value} matches {asset.display_name}"
        db.add(Notification(organisation_id=org_id, kind="threat", message=message, link="/threats"))

    active = select(ThreatIndicator).where(ThreatIndicator.organisation_id == org_id, ThreatIndicator.expires_at > now)
    for indicator in db.scalars(active):
        for asset in assets:
            shared = asset.attributes.get("shared_hosting") is True
            hit = correlate.match_indicator(
                indicator.indicator_type,
                indicator.value,
                asset.asset_type,
                asset.canonical_identifier,
                shared_hosting=shared,
            )
            if hit:
                add(indicator, asset, *hit)
        if indicator.indicator_type == "domain":
            similar = correlate.lookalike(indicator.value, sorted(owned))
            if similar:
                add(
                    indicator,
                    owned[similar[0]],
                    "lookalike_domain",
                    f"{indicator.value} {similar[1]}",
                    "Medium",
                )
    db.flush()


# --- risk --------------------------------------------------------------------------------------------------


def criticality_by_asset(db: Session, org_id: str, assets: list[Asset]) -> dict[str, str]:
    """An analyst's own value wins; otherwise the most critical mapped business service is used."""
    levels = {a.id: a.criticality for a in assets}
    rows = db.execute(
        select(ServiceMapping.asset_id, BusinessService.criticality)
        .join(BusinessService, BusinessService.id == ServiceMapping.service_id)
        .where(BusinessService.organisation_id == org_id)
    )
    own = {a.id for a in assets if a.criticality != "Not set"}
    for asset_id, level in rows:
        if asset_id in levels and asset_id not in own:
            levels[asset_id] = max(levels[asset_id], level, key=LEVELS.index)
    return levels


def _score(db: Session, org_id: str) -> None:
    assets = _assets(db, org_id)
    by_id = {a.id: a for a in assets}
    levels = criticality_by_asset(db, org_id, assets)
    dependents: dict[str, set[str]] = defaultdict(set)
    for source, target in db.execute(
        select(Relationship.source_asset_id, Relationship.target_asset_id).where(Relationship.organisation_id == org_id)
    ):
        dependents[target].add(source)
    for service, asset_id in db.execute(select(ServiceMapping.service_id, ServiceMapping.asset_id)):
        dependents[asset_id].add(service)
    cves = {v.cve_id: v for v in db.scalars(select(Vulnerability))}
    for finding in db.scalars(select(Finding).where(Finding.organisation_id == org_id)):
        asset = by_id.get(finding.asset_id)
        if asset is None or not finding.current or finding.applicability not in matching.OPEN_STATES:
            finding.risk_score, finding.risk_band, finding.risk_detail = None, "Not scored", {}
            finding.validation_priority = False
            continue
        vuln = cves.get(finding.key)
        detail = risk.estimate(
            cvss=vuln.cvss_score if vuln else None,
            severity=finding.severity,
            epss=vuln.epss if vuln else None,
            kev=bool(vuln and vuln.kev),
            criticality=levels[asset.id],
            live_verified=asset.live_verified,
            dependents=len(dependents[asset.id]),
            applicability=finding.applicability,
            confidence=finding.confidence,
        )
        finding.risk_score, finding.risk_band = detail["score"], detail["band"]
        finding.validation_priority, finding.risk_detail = detail["validation_priority"], detail
