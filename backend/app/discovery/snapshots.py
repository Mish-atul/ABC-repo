"""Scan snapshots and change detection."""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Asset, ScanJob, ScanSnapshot

KINDS = {
    "assets": "asset",
    "endpoints": "endpoint",
    "technologies": "technology",
    "relationships": "external reference",
}


def diff_states(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for section, kind in KINDS.items():
        old, new = before.get(section, {}), after.get(section, {})
        for key in sorted(old.keys() | new.keys()):
            entry = {"kind": kind, "key": key, "before": old.get(key), "after": new.get(key)}
            if key not in old:
                changes.append(entry | {"change": "added"})
            elif key not in new:
                changes.append(entry | {"change": "not_seen"})
            elif old[key] != new[key]:
                changes.append(entry | {"change": "modified"})
    return changes


def record_snapshot(db: Session, job: ScanJob, state: dict[str, Any], *, partial: bool) -> ScanSnapshot:
    """Compare with the last complete scan of the same scope and profile.

    A partial scan may report additions and modifications, but says nothing about absence.
    """
    baseline = db.scalar(
        select(ScanSnapshot)
        .where(
            ScanSnapshot.scope_id == job.scope_id,
            ScanSnapshot.profile == job.profile,
            ScanSnapshot.partial.is_(False),
            ScanSnapshot.scan_job_id != job.id,
        )
        .order_by(ScanSnapshot.created_at.desc())
        .limit(1)
    )
    changes = diff_states(baseline.state, state) if baseline else []
    if partial:
        changes = [c for c in changes if c["change"] != "not_seen"]
    elif baseline:
        known = baseline.state.get("asset_ids", {})
        gone = known.keys() - state["asset_ids"].keys()
        limit = get_settings().absent_scans_before_retired
        for asset in db.scalars(select(Asset).where(Asset.id.in_(gone))):
            asset.missed_scans += 1
            asset.lifecycle_status = (
                "retired_candidate" if asset.missed_scans >= limit else "not_seen_in_latest_scan"
            )
        # Carry absent assets forward so repeated absence keeps counting.
        state["asset_ids"] = known | state["asset_ids"]
    snapshot = ScanSnapshot(
        organisation_id=job.organisation_id,
        scan_job_id=job.id,
        scope_id=job.scope_id or "",
        profile=job.profile,
        partial=partial,
        baseline_job_id=baseline.scan_job_id if baseline else None,
        state=state,
        changes=changes,
    )
    db.add(snapshot)
    return snapshot
