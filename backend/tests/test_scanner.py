"""The whole pipeline over real sockets against a local fixture site."""

from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app import worker
from app.db import SessionLocal, utcnow
from app.models import (
    Asset,
    AssetObservation,
    AuditEvent,
    ControlFlag,
    Endpoint,
    Evidence,
    Relationship,
    ScanEvent,
    ScanJob,
    ScanSnapshot,
    Scope,
    TechnologyFingerprint,
    new_id,
)

HTML = {"Content-Type": "text/html"}


def queue(db, scope, profile="LOW_IMPACT_DISCOVERY"):
    job = ScanJob(
        id=new_id(),
        organisation_id=scope.organisation_id,
        scope_id=scope.id,
        profile=profile,
        requested_by="analyst",
        synthetic_lab=True,
    )
    db.add(job)
    db.commit()
    return job


def scan(db, scope, profile="LOW_IMPACT_DISCOVERY", **options):
    job = queue(db, scope, profile)
    assert worker.process_one(db, **options).id == job.id
    return job


def endpoints(db):
    return {(e.method, e.path): e for e in db.scalars(select(Endpoint))}


def count(db, model):
    return db.scalar(select(func.count()).select_from(model))


def test_low_impact_scan_builds_evidence_backed_inventory(db, target, site):
    job = scan(db, target)
    assert (job.status, job.stop_reason) == ("completed", "")
    web = db.scalar(select(Asset).where(Asset.asset_type == "web_application"))
    assert (web.canonical_identifier, web.attributes["title"]) == (site.origin, "Fixture Shop")
    assert web.environment == "Unknown" and web.live_verified and web.source_class == "LOCAL_LAB"

    found = endpoints(db)
    assert found["GET", "/about"].basis == "observed"
    assert found["GET", "/users/{id}"].parameter_names == ["token"]
    assert found["ANY", "/api/ghost"].basis == "inferred"
    assert found["ANY", "/api/v1/items"].api_version == "v1"
    assert found["POST", "/api/login"].parameter_names == ["email", "password"]
    # No probing of inferred routes outside LAB_ACTIVE_TEST, and robots.txt is respected.
    assert not {"/api/ghost", "/api/secure", "/private/x", "/openapi.json"} & set(site.hits)

    tech = {t.product: t for t in db.scalars(select(TechnologyFingerprint))}
    assert tech["nginx"].version == "1.25.3" and tech["jQuery"].version == "3.7.1"
    assert tech["Angular"].version_status == "version_unknown"
    assert all(db.get(Evidence, t.evidence_id) for t in tech.values())

    external = db.scalars(select(Asset).where(Asset.asset_type == "external_host")).all()
    assert {a.canonical_identifier for a in external} == {"cdn.example.test", "partner.example.test"}
    assert all(a.ownership_status == "third_party_candidate" and not a.live_verified for a in external)
    assert count(db, Relationship) == 3


def test_secrets_never_reach_the_database(db, target):
    scan(db, target)
    stored = " ".join(e.content + e.source_reference for e in db.scalars(select(Evidence)))
    stored += " ".join(e.message for e in db.scalars(select(ScanEvent)))
    assert "hunter2hunter2" not in stored and "abc123secret" not in stored


def test_lab_verification_separates_real_routes_from_catch_all(db, target, site):
    job = scan(db, target, "LAB_ACTIVE_TEST")
    assert job.status == "completed"
    found = endpoints(db)
    assert found["GET", "/api/v1/items"].basis == "observed"
    # Confirming a route promotes the inferred row; it must not be counted twice.
    assert ("ANY", "/api/v1/items") not in found and found["ANY", "/api/ghost"].basis == "inferred"
    assert found["GET", "/api/secure"].authentication == "observed"
    assert "/api/ghost" in site.hits and ("GET", "/api/ghost") not in found


def test_identical_scans_are_idempotent_and_have_no_diff(db, target):
    tables = (Asset, Endpoint, TechnologyFingerprint, Relationship)
    scan(db, target)
    before = [count(db, m) for m in tables]
    web = db.scalar(select(Asset).where(Asset.asset_type == "web_application"))
    assert web.lifecycle_status == "newly_discovered"
    second = scan(db, target)
    assert [count(db, m) for m in tables] == before
    snapshot = db.scalar(select(ScanSnapshot).where(ScanSnapshot.scan_job_id == second.id))
    assert snapshot.changes == [] and snapshot.baseline_job_id
    assert web.lifecycle_status == "active"


def test_changes_and_repeated_absence(db, target, site):
    scan(db, target)
    status, headers, html = site.routes["/"]
    html = html.replace("Fixture Shop", "New Shop").replace("cdn.example.test", "cdn2.example.test")
    site.routes["/"] = (status, headers, html.replace("/about", "/contact"))
    site.routes["/contact"] = (200, HTML, "<title>Contact</title>")
    second = scan(db, target)
    changes = db.scalar(select(ScanSnapshot).where(ScanSnapshot.scan_job_id == second.id)).changes
    keys = {(c["change"], c["key"].removeprefix("GET " + site.origin)) for c in changes}
    assert ("added", "/contact") in keys and ("not_seen", "/about") in keys
    assert ("added", "external_host cdn2.example.test") in keys
    gone = db.scalar(select(Asset).where(Asset.canonical_identifier == "cdn.example.test"))
    assert gone.lifecycle_status == "not_seen_in_latest_scan"
    scan(db, target)
    scan(db, target)
    assert gone.lifecycle_status == "retired_candidate"
    site.routes["/"] = (status, headers, html.replace("cdn2.", "cdn."))
    scan(db, target)
    assert (gone.lifecycle_status, gone.missed_scans) == ("active", 0)


@pytest.mark.parametrize("status", [403, 429])
def test_block_stops_immediately_and_marks_nothing_absent(db, target, site, status):
    scan(db, target)
    hits = len(site.hits)
    site.routes["/about"] = (status, {}, "blocked")
    job = scan(db, target)
    assert job.status == "stopped" and job.stop_reason.startswith(f"BLOCKED_{status}")
    assert site.hits[hits:] == ["/", "/robots.txt", "/about"]
    assert job.result["partial"] is True
    assert not db.scalars(select(Asset).where(Asset.missed_scans > 0)).all()
    # Nothing restarts by itself.
    assert worker.process_one(db) is None and len(site.hits) == hits + 3


def test_server_errors_trip_the_breaker(db, target, site):
    site.routes["/"] = (200, HTML, "".join(f'<a href="/p{i}">x</a>' for i in range(20)))
    site.routes |= {f"/p{i}": (503, {}, "down") for i in range(20)}
    job = scan(db, target)
    assert job.stop_reason.startswith("CIRCUIT_5XX") and job.status_histogram["503"] == 5


def test_latency_trips_the_breaker(db, target, site):
    site.routes["/"] = (200, HTML, "".join(f'<a href="/s{i}">x</a>' for i in (1, 2, 3, 4)))
    site.routes |= {f"/s{i}": site.slow(0.6) for i in (1, 2, 3, 4)}
    job = scan(db, target)
    assert job.stop_reason.startswith("CIRCUIT_SLOW") and "/s4" not in site.hits


def test_redirects_are_rechecked(db, target, site):
    for location in (
        "http://evil.test/",
        "http://169.254.169.254/latest/",
        "//evil.test/x",
        "http://127.0.0.1:1/",
        "file:///etc/passwd",
    ):
        site.routes["/about"] = (302, {"Location": location}, "")
        job = scan(db, target)
        assert (job.status, job.blocked_count) == ("completed", 1), location
    site.hits.clear()
    site.routes["/about"] = (302, {"Location": "/about"}, "")
    assert scan(db, target).status == "completed"
    assert site.hits.count("/about") == 6


def test_dns_rebinding_cannot_move_a_request(db, target, site):
    target.hosts = [{"host": "shop.test", "include_subdomains": False}]
    db.commit()
    answers = iter([["127.0.0.1"]] + [["93.184.216.34"]] * 50)
    job = scan(db, target, resolver=lambda h, p: next(answers))
    assert site.hits == ["/"] and site.hosts == [f"shop.test:{site.port}"]
    assert job.request_count == 1 and job.blocked_count > 1


def test_budgets(db, target, site):
    target.max_requests_per_job = 3
    db.commit()
    job = scan(db, target)
    assert job.stop_reason.startswith("JOB_BUDGET_EXHAUSTED") and len(site.hits) == job.request_count == 3
    target.max_requests_per_job, target.max_requests_per_day = 50, 5
    db.commit()
    job = scan(db, target)
    assert job.stop_reason.startswith("DAILY_BUDGET_EXHAUSTED") and len(site.hits) == 5


def _stop_running_job(session, _scope_id):
    session.scalar(select(ScanJob).where(ScanJob.status == "running")).control = "stop"


def _engage_kill_switch(session, scope_id):
    session.get(Scope, scope_id).kill_switch = True


def _expire(session, scope_id):
    session.get(Scope, scope_id).expires_at = utcnow()


def _emergency(session, _scope_id):
    session.merge(ControlFlag(name="emergency_stop", enabled=True))


@pytest.mark.parametrize(
    ("code", "change"),
    [
        ("OPERATOR_STOP", _stop_running_job),
        ("SCOPE_KILL_SWITCH", _engage_kill_switch),
        ("APPROVAL_EXPIRED", _expire),
        ("EMERGENCY_STOP", _emergency),
    ],
)
def test_controls_take_effect_mid_scan(db, target, site, code, change):
    def reply():
        with SessionLocal() as other:
            change(other, target.id)
            other.commit()
        return (200, HTML, "<p>x</p>")

    site.routes["/about"] = reply
    job = scan(db, target)
    assert job.stop_reason.startswith(code)
    assert site.hits[-1] == "/about"


def test_pause_and_resume(db, target, site):
    naps = []

    def nap(seconds):
        if seconds != 0.5:
            return
        naps.append(len(site.hits))
        with SessionLocal() as other:
            job = other.scalar(select(ScanJob))
            assert job.status == "paused"
            if len(naps) == 3:
                job.control = "run"
                other.commit()

    job = queue(db, target)
    job.control = "pause"
    db.commit()
    worker.process_one(db, sleep=nap)
    assert naps == [0, 0, 0] and job.status == "completed"


def test_oversized_and_hostile_content(db, target, site):
    body = b"\xff<a href='/z'>" + b"A" * 6_000_000
    site.routes["/about"] = (200, {"Content-Type": "text/html; charset=nope"}, body)
    assert scan(db, target).status == "completed"
    big = db.scalar(select(Evidence).where(Evidence.source_reference.like("%/about")))
    assert len(big.content) <= 8000 and "size limit" in big.content


def test_unreachable_target_fails_clearly(db, target):
    target.ports = [1]
    db.commit()
    job = scan(db, target)
    assert job.status == "failed" and job.stop_reason.startswith("NO_RESPONSE")


def test_worker_crash_recovery_does_not_duplicate(db, target, monkeypatch):
    from app.discovery import scanner

    def crash(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(scanner, "record_snapshot", crash)
    job = queue(db, target)
    with pytest.raises(KeyboardInterrupt):
        worker.process_one(db)
    db.rollback()
    monkeypatch.undo()
    assert db.get(ScanJob, job.id, populate_existing=True).status == "running"
    assert worker.recover_interrupted(db) == 0  # the heartbeat is still fresh
    job.heartbeat_at = utcnow() - timedelta(minutes=5)
    db.commit()
    assert worker.recover_interrupted(db) == 1
    assert job.status == "interrupted" and worker.process_one(db) is None
    counts = [count(db, m) for m in (Asset, Endpoint)]
    scan(db, target)
    assert [count(db, m) for m in (Asset, Endpoint)] == counts


def test_internal_error_leaves_a_terminal_job(db, target, monkeypatch):
    from app.discovery import parsers

    monkeypatch.setattr(parsers, "parse_html", lambda *_: 1 / 0)
    job = scan(db, target)
    assert (job.status, job.stop_reason) == ("failed", "INTERNAL_ERROR: ZeroDivisionError")


def test_conflicting_versions_lower_confidence(db, target, site):
    script = '<script src="https://cdn.example.test/jquery-1.12.4.min.js"></script>'
    site.routes["/about"] = (200, HTML, script)
    scan(db, target)
    rows = db.scalars(select(TechnologyFingerprint).where(TechnologyFingerprint.product == "jQuery")).all()
    assert {r.version for r in rows} == {"3.7.1", "1.12.4"}
    assert all(r.conflict and r.confidence == "Low" for r in rows)


def test_worker_actions_are_audited(db, target):
    job = scan(db, target)
    event = db.scalar(select(AuditEvent).where(AuditEvent.object_id == job.id))
    assert (event.actor_type, event.action, event.outcome) == ("worker", "scan.completed", "success")
    assert count(db, AssetObservation) >= 4
