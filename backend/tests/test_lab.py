"""Ground-truth checks against the self-hosted Juice Shop. Run with: python scripts/kav.py test-lab"""

import pytest
from sqlalchemy import select

from app import worker
from app.models import Asset, Endpoint, Evidence, ScanJob, ScanSnapshot, TechnologyFingerprint, new_id

pytestmark = pytest.mark.lab

# Verified by hand against Juice Shop v20.5.0. Hidden items are listed so that misses stay visible.
KNOWN_ROUTES = {
    "/": "observed",
    "/api/Products": "observed",
    "/api/Challenges": "observed",
    "/api/Users": "observed",
    "/rest/user/whoami": "observed",
    "/rest/wallet/balance": "observed",
    "/rest/user/login": "inferred",
    "/rest/track-order": "inferred",
    "/b2b/v2/orders": "documented",
}


def scan(db, world, profile):
    scope = world.scope
    job = ScanJob(
        id=new_id(),
        organisation_id=scope.organisation_id,
        scope_id=scope.id,
        profile=profile,
        requested_by="lab-test",
        synthetic_lab=True,
    )
    db.add(job)
    db.commit()
    worker.process_one(db)
    assert job.status == "completed", job.stop_reason
    return job


def test_lab_ground_truth_and_repeatability(db, world):
    first = scan(db, world, "LAB_ACTIVE_TEST")
    routes = {e.path: e for e in db.scalars(select(Endpoint))}
    assert {path: routes[path].basis for path in KNOWN_ROUTES} == KNOWN_ROUTES
    assert routes["/api/Users"].authentication == "observed"
    assert len(routes) == db.query(Endpoint).count(), "a route is listed twice"

    tech = {t.product: t for t in db.scalars(select(TechnologyFingerprint))}
    assert tech["Express"].version_status == "range" and tech["Express"].version.startswith("^4")
    assert tech["Angular"].version_status == "version_unknown"

    web = db.scalar(select(Asset).where(Asset.asset_type == "web_application"))
    assert (web.attributes["title"], web.environment) == ("OWASP Juice Shop", "Unknown")
    external = db.scalars(select(Asset).where(Asset.asset_type == "external_host")).all()
    assert external and not any(a.live_verified for a in external)
    references = db.scalars(select(Evidence.source_reference)).all()
    assert references and all(r.startswith("http://127.0.0.1:3000/") for r in references)
    assert first.request_count <= world.scope.max_requests_per_job and first.blocked_count == 0

    second = scan(db, world, "LAB_ACTIVE_TEST")
    snapshot = db.scalar(select(ScanSnapshot).where(ScanSnapshot.scan_job_id == second.id))
    assert snapshot.changes == []


def test_low_impact_profile_sends_few_requests(db, world):
    job = scan(db, world, "LOW_IMPACT_DISCOVERY")
    assert job.request_count <= 10 and set(job.status_histogram) == {"200"}
    assert all(e.basis != "observed" or e.path == "/" for e in db.scalars(select(Endpoint)))
