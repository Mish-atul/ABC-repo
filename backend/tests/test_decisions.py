"""Graph, choke points, simulation, findings API, remediation, schedules, DNS and reports."""

import copy
import itertools
import json
import random
import socket
import threading
from datetime import UTC, datetime, timedelta

import dns.message
import dns.rrset
import networkx as nx
import pytest
from sqlalchemy import func, select
from test_api import code, org

from app import graph as g
from app import worker
from app.config import get_settings
from app.db import utcnow
from app.demo import seed_demo
from app.jobs import next_run, tick
from app.models import (
    Asset,
    ControlFlag,
    Finding,
    GraphSnapshot,
    Membership,
    Notification,
    Relationship,
    ScanJob,
    Schedule,
    ThirdParty,
    User,
    new_id,
)


@pytest.fixture
def demo(world, db):
    row = seed_demo(db)
    for user_id in db.scalars(select(User.id)):
        db.merge(Membership(user_id=user_id, organisation_id=row.id))
    db.commit()
    return row


# --- graph mathematics on known graphs ---


def toy(edges, services, weak, score=100):
    """`edges` are asset -> asset 'calls'; `services` maps a service to its asset; `weak` assets have a finding."""
    names = {n for e in edges for n in e} | set(services.values()) | set(weak)
    nodes = [
        {"id": n, "type": "web_application", "label": n, "link": "", "criticality": "Not set"} for n in sorted(names)
    ]
    nodes += [{"id": s, "type": "business_service", "label": s, "link": "", "criticality": "Low"} for s in services]
    nodes += [{"id": f"f-{w}", "type": "finding", "label": f"f-{w}", "link": "", "score": score} for w in weak]
    common = {"basis": "observed", "confidence": "High", "evidence_id": "e"}
    links = [{"source": a, "target": b, "type": "calls"} for a, b in edges]
    links += [{"source": a, "target": s, "type": "supports"} for s, a in services.items()]
    links += [{"source": w, "target": f"f-{w}", "type": "potentially_affected_by"} for w in weak]
    return {"nodes": nodes, "edges": [x | common | {"id": f"{x['source']}>{x['target']}"} for x in links]}


def test_known_choke_point():
    graph = toy([("a", "hub"), ("b", "hub"), ("c", "hub")], {"S": "hub"}, ["a", "b", "c"])
    result = g.choke_points(graph)
    assert result["path_count"] == 3 and result["minimum_cut"] == ["hub"]
    top = result["candidates"][0]
    assert (top["label"], top["paths"], top["weight_share"]) == ("hub", 3, 1.0)
    assert result["fix_order"] == [{"id": "hub", "label": "hub", "paths_left": 0, "weight_left_share": 0.0}]


def test_cycles_and_disconnected_parts_terminate():
    graph = toy([("a", "b"), ("b", "a"), ("x", "y")], {"S": "b"}, ["a", "x"])
    assert [p["labels"] for p in g.paths(graph)["paths"]] == [["Internet", "a", "b", "S"]]
    empty = g.choke_points({"nodes": [], "edges": []})
    assert empty["candidates"] == [] and "No business service" in empty["gaps"][0]


def test_path_enumeration_is_bounded(monkeypatch):
    monkeypatch.setattr(g, "MAX_PATHS", 50)
    layers = [[f"{layer}{i}" for i in range(5)] for layer in "abcd"]
    edges = [(x, y) for a, b in itertools.pairwise(layers) for x in a for y in b] + [(d, "end") for d in layers[-1]]
    result = g.paths(toy(edges, {"S": "end"}, layers[0]))
    assert len(result["paths"]) == 50 and result["truncated"]


def test_minimum_cut_agrees_with_brute_force():
    rng = random.Random(4)
    for _ in range(25):
        names = [f"n{i}" for i in range(6)]
        edges = [(a, b) for a in names for b in names if a < b and rng.random() < 0.45]
        graph = toy(edges, {"S": "n5"}, ["n0", "n1"])
        model, _ = g.exposure(graph)
        cut = g.choke_points(graph)["minimum_cut"]

        def separates(removed, model=model):
            rest = model.subgraph(set(model) - set(removed))
            return not nx.has_path(rest, g.INTERNET, "S")

        best = next(k for k in range(7) if any(separates(c) for c in itertools.combinations(names, k)))
        assert separates(cut) and len(cut) == best


# --- demo graph and simulation ---


def test_graph_edges_have_evidence_and_snapshots_repeat(demo, db):
    graph = g.build(db, demo.id)
    for edge in graph["edges"]:
        assert edge["evidence_id"] or edge["type"] in ("supports", "correlates_with"), edge
    assert {e["basis"] for e in graph["edges"]} == {"observed", "inferred", "analyst"}
    first, second = g.snapshot(db, demo.id), g.snapshot(db, demo.id)
    assert first.id == second.id and g.choke_points(first.graph) == g.choke_points(second.graph)


def test_simulation_never_changes_live_data(demo, db, login):
    admin = login("admin")
    base = f"/organisations/{demo.id}"
    view = admin.get(base + "/graph").json()
    nodes = {n["label"]: n["id"] for n in view["graph"]["nodes"]}

    def state():
        tables = (Asset, Finding, Relationship, ThirdParty)
        return [db.scalar(select(func.count()).select_from(t)) for t in tables], copy.deepcopy(g.build(db, demo.id))

    before = state()
    api = nodes["https://api.meridianbank.example"]
    kinds = {
        "patch": api,
        "isolate": api,
        "restrict": api,
        "add_control": api,
        "remove_dependency": nodes["PaySetu (fictional)"],
    }
    weights = {}
    for kind, target in kinds.items():
        body = {"name": kind, "snapshot_id": view["snapshot_id"], "actions": [{"kind": kind, "target": target}]}
        reply = admin.post(base + "/simulations", body)
        assert reply.status_code == 201, reply.text
        result = reply.json()
        assert result["simulated"] and result["before"]["paths"] == view["path_count"]
        weights[kind] = (result["after"]["paths"], result["after"]["weight"] / result["before"]["weight"])
    assert weights["isolate"][0] < weights["patch"][0] < view["path_count"]
    assert weights["add_control"][0] == view["path_count"] and weights["add_control"][1] < 1
    assert state() == before
    again = admin.post(base + "/simulations", {"name": "again", "snapshot_id": view["snapshot_id"],
                                               "actions": [{"kind": "isolate", "target": api}]}).json()  # fmt: skip
    assert again["after"]["paths"] == weights["isolate"][0]
    twice = [{"kind": "isolate", "target": api}] * 2
    reply = admin.post(base + "/simulations", {"name": "bad", "snapshot_id": view["snapshot_id"], "actions": twice})
    assert code(reply) == "UNKNOWN_TARGET"


# --- findings workflow ---


def test_finding_filters_review_and_history(demo, login, db):
    analyst = login("analyst")
    base = f"/organisations/{demo.id}"
    total = analyst.get(base + "/findings").json()["total"]
    summary = analyst.get(base + "/intelligence/summary").json()
    assert summary["open_findings"] == total == sum(summary["by_band"].values())
    for path, number in (
        ("validation_priority=true", summary["needs_validation"]),
        ("risk_band=Critical", summary["by_band"]["Critical"]),
        ("assignee=unassigned", summary["unassigned"]),
    ):
        assert analyst.get(f"{base}/findings?{path}").json()["total"] == number, path
    rows = analyst.get(base + "/findings?kev=true").json()["items"]
    assert rows and all(r["kev"] for r in rows)
    scores = [r["risk_score"] for r in analyst.get(base + "/findings").json()["items"]]
    assert scores == sorted(scores, reverse=True)

    url = f"{base}/findings/{rows[0]['id']}"
    assert analyst.post(url, {"review_status": "confirmed"}).status_code == 422
    assert code(analyst.post(url, {"review_status": "resolved", "reason": "skip"})) == "INVALID_TRANSITION"
    assert code(analyst.post(url, {"assignee": "ghost", "reason": "who"})) == "UNKNOWN_USER"
    assert code(analyst.post(url, {"assignee": "analyst", "ticket": "T-1", "reason": "two"})) == "ONE_CHANGE"
    assert analyst.post(url, {"assignee": "analyst", "reason": "mine"}).json()["assignee"] == "analyst"
    assert analyst.post(url, {"due_date": "2020-01-01", "reason": "late"}).status_code == 200
    assert analyst.get(base + "/intelligence/summary").json()["overdue"] == 1
    analyst.post(url, {"review_status": "false_positive", "reason": "Checked on the host, password=hunter22222"})
    detail = analyst.get(url).json()
    assert "hunter22222" not in json.dumps(detail) and detail["false_positive_reason"].startswith("Checked")
    assert [e["kind"] for e in detail["events"]][:3] == ["review_status", "due_date", "assignee"]
    assert analyst.get(base + "/findings").json()["total"] == total - 1
    assert analyst.get(base + "/findings?state=closed").json()["total"] >= 2
    assert analyst.post(url, {"review_status": "reopened", "reason": "New scan"}).json()["review_status"] == "reopened"


def test_not_applicable_finding_cannot_be_confirmed(demo, login, db):
    row = db.scalar(select(Finding).where(Finding.applicability == "not_applicable"))
    reply = login("admin").post(
        f"/organisations/{demo.id}/findings/{row.id}", {"review_status": "confirmed", "reason": "because"}
    )
    assert code(reply) == "NO_EVIDENCE"


def test_bulk_update_is_all_or_nothing(demo, login, db):
    admin = login("admin")
    base = f"/organisations/{demo.id}/findings"
    ids = [r["id"] for r in admin.get(base + "?page_size=3").json()["items"]]
    admin.post(f"{base}/{ids[2]}", {"review_status": "false_positive", "reason": "checked"})
    body = {"ids": ids, "review_status": "confirmed", "reason": "bulk"}
    assert code(admin.post(base + "/bulk", body)) == "INVALID_TRANSITION"
    assert {r["review_status"] for r in admin.get(base + "?state=all").json()["items"]} == {"new", "false_positive"}
    assert admin.post(base + "/bulk", body | {"ids": ids[:2]}).json() == {"updated": 2}


def test_intelligence_permissions_and_isolation(demo, login, outsider, db):
    db.delete(db.get(Membership, (db.scalar(select(User.id).where(User.username == "outsider")), demo.id)))
    db.commit()
    finding = db.scalar(select(Finding.id))
    party = db.scalar(select(ThirdParty.id))
    body = {"review_status": "confirmed", "reason": "xyz"}
    base = f"/organisations/{demo.id}"
    assert login("exec").post(f"{base}/findings/{finding}", body).status_code == 403
    assert login("exec").get(f"{base}/reports/executive").status_code == 403
    assert login("analyst").post("/feeds/nvd", {}).status_code == 403
    assert (
        login("auditor").post(f"{base}/third-parties/{party}", {"identity": "confirmed", "reason": "abc"}).status_code
        == 403
    )
    for path in ("findings", "third-parties", "indicators", "graph", "choke-points", "simulations", "schedules", "services",
                 "remediations", "notifications", "reports/executive", "intelligence/summary", f"findings/{finding}"):  # fmt: skip
        assert outsider.get(f"{base}/{path}").status_code == 404, path


def test_remark_needs_a_person(demo, login, db):
    analyst = login("analyst")
    base = f"/organisations/{demo.id}"
    finding = analyst.get(base + "/findings").json()["items"][0]["id"]
    made = analyst.post(f"{base}/findings/{finding}/remarks").json()
    assert made["source"] == "template" and made["fallback_reason"] == "No model is configured"
    remark = analyst.get(f"{base}/findings/{finding}").json()["remarks"][0]
    assert remark["status"] == "draft" and db.get(Finding, finding).review_status == "new"
    edited = remark["content"] | {"next_step": "Ask the platform team to confirm the version."}
    analyst.post(f"{base}/remarks/{remark['id']}", {"decision": "approved", "content": edited})
    again = analyst.get(f"{base}/findings/{finding}").json()["remarks"][0]
    assert (again["status"], again["reviewer"]) == ("approved", "analyst")
    assert again["content"]["next_step"].startswith("Ask the platform team")
    assert code(analyst.post(f"{base}/remarks/{remark['id']}", {"decision": "rejected"})) == "ALREADY_REVIEWED"


def test_third_party_concentration_and_review(demo, login):
    admin = login("admin")
    url = f"/organisations/{demo.id}/third-parties"
    rows = {r["name"]: r for r in admin.get(url).json()["items"]}
    pay = rows["PaySetu (fictional)"]
    assert len(pay["dependent_assets"]) == 2 and pay["services"] == ["Net banking", "Payments"]
    assert all(r["identity"] == "inferred" and r["links"][0]["evidence_id"] for r in rows.values())
    assert admin.post(f"{url}/{pay['id']}", {"identity": "confirmed", "reason": "Contract seen"}).json() == {
        "identity": "confirmed"
    }


def test_threat_matches_are_defanged_and_reviewable(demo, login):
    admin = login("admin")
    base = f"/organisations/{demo.id}"
    rows = admin.get(base + "/indicators?matched=true").json()["items"]
    assert len(rows) == 4 and all("." not in r["value"].replace("[.]", "") for r in rows)
    match = rows[0]["matches"][0]
    admin.post(f"{base}/indicator-matches/{match['id']}", {"status": "dismissed", "reason": "Not ours"})
    graph = admin.get(base + "/graph").json()["graph"]
    assert sum(n["type"] == "threat_indicator" for n in graph["nodes"]) == 3


def test_indicator_import_rules(world, login):
    admin = login("admin")
    url = org(world, "/imports/indicators")
    today = utcnow().date().isoformat()
    item = {"type": "domain", "value": "bad[.]test", "category": "phishing", "reference": "report 1",
            "first_seen": today, "last_seen": today}  # fmt: skip
    rows = [item, item | {"value": "not valid!"}, item | {"password": "x"}, item | {"type": "ip", "value": "999.1.1.1"},
            item | {"type": "url", "value": "hxxp://bad[.]test/a?token=secret123"},
            item | {"type": "ip", "value": "198.51.100.7", "last_seen": "2020-01-01", "first_seen": "2020-01-01"}]  # fmt: skip
    body = {"source_name": "Test feed", "source_class": "PROVIDER", "indicators": rows}
    for _ in range(2):
        reply = admin.post(url, body)
        assert reply.json()["imported"] == 3 and [r["index"] for r in reply.json()["rejected"]] == [1, 2, 3]
    stored = admin.get(org(world, "/indicators")).json()["items"]
    assert len(stored) == 3 and "secret123" not in json.dumps(stored)
    assert admin.get(org(world, "/indicators?validity=expired")).json()["total"] == 1
    misp = {"Event": {"uuid": "u1", "Orgc": {"name": "CERT"}, "Attribute": [
        {"type": "domain", "value": "worse.test", "to_ids": True, "timestamp": "1760000000"},
        {"type": "email-src", "value": "a@b.test", "timestamp": "1760000000"}]}}  # fmt: skip
    reply = admin.post(url, misp).json()
    assert (reply["dataset"], reply["imported"], len(reply["rejected"])) == ("MISP: CERT", 1, 1)
    assert (
        code(admin.post(org(world, "/imports/indicators", seed=True), body | {"source_class": "SIMULATED"}))
        == "IMPORT_REJECTED"
    )


def test_network_import_only_enriches_known_addresses(demo, login, db):
    admin = login("admin")
    url = f"/organisations/{demo.id}/imports/networks"
    record = {"prefix": "203.0.113.0/24", "asn": 64500, "as_name": "Example", "provider_kind": "enterprise",
              "source_url": "https://registry.example/1", "collected_on": "2026-01-01"}  # fmt: skip
    before = db.scalar(select(func.count()).select_from(Asset))
    rows = [record, record | {"prefix": "203.0.113.20/32", "as_name": "Narrower", "provider_kind": "cdn"},
            record | {"prefix": "203.0.113.5/24"}]  # fmt: skip
    reply = admin.post(url, rows).json()
    assert len(reply["rejected"]) == 1 and db.scalar(select(func.count()).select_from(Asset)) == before
    items = admin.get(f"/organisations/{demo.id}/assets?asset_type=ip_address").json()["items"]
    names = {a["canonical_identifier"]: a["attributes"]["as_name"] for a in items}
    assert names.pop("203.0.113.20") == "Narrower" and set(names.values()) == {"Example"}


# --- remediation ---


def test_fix_is_verified_only_by_newer_evidence(demo, login, db):
    analyst, admin = login("analyst"), login("admin")
    base = f"/organisations/{demo.id}"
    row = db.scalar(select(Finding).where(Finding.key == "CVE-2021-41773"))
    body = {"title": "Upgrade Apache on UAT", "action": "Upgrade to 2.4.62", "finding_ids": [row.id]}
    fix = analyst.post(base + "/remediations", body).json()
    url = f"{base}/remediations/{fix['id']}"
    assert fix["status"] == "proposed" and fix["evidence_says"] == "not_rechecked"
    assert code(analyst.post(url, {"status": "approved", "reason": "go on"})) == "FORBIDDEN"
    assert code(admin.post(url, {"status": "verified", "reason": "skip"})) == "INVALID_TRANSITION"
    admin.post(url, {"status": "approved", "reason": "Agreed"})
    analyst.post(url, {"status": "implemented", "reason": "Done by the host team"})
    assert code(analyst.post(url, {"status": "verified", "reason": "trust me"})) == "NOT_VERIFIED"
    db.expire_all()
    row = db.get(Finding, row.id)
    row.last_seen_at = utcnow()
    db.commit()
    assert analyst.get(base + "/remediations").json()[0]["evidence_says"] == "still_open"
    row.current = False
    db.commit()
    done = analyst.post(url, {"status": "verified", "reason": "New scan shows 2.4.62"}).json()
    assert done["status"] == "verified" and len(done["history"]) == 3


# --- schedule ---


@pytest.fixture
def schedule(world, target, db):
    row = Schedule(id=new_id(), organisation_id=world.lab.id, scope_id=target.id, profile="LOW_IMPACT_DISCOVERY",
                   next_run_at=utcnow() - timedelta(minutes=1), created_by="admin", jitter_minutes=0)  # fmt: skip
    db.add(row)
    db.commit()
    return row


def test_48_hour_cadence_jitter_and_quiet_hours():
    start = datetime(2026, 1, 1, 10, tzinfo=UTC)
    row = Schedule(interval_hours=48, jitter_minutes=0, quiet_start="", quiet_end="")
    assert next_run(row, start) == start + timedelta(hours=48)
    row.jitter_minutes = 30
    assert all(timedelta(hours=48) <= next_run(row, start) - start <= timedelta(hours=48.5) for _ in range(50))
    row.jitter_minutes, row.quiet_start, row.quiet_end = 0, "22:00", "06:00"
    assert next_run(row, start.replace(hour=23)) == datetime(2026, 1, 4, 6, tzinfo=UTC)
    assert next_run(row, start.replace(hour=3)) == datetime(2026, 1, 3, 6, tzinfo=UTC)
    assert next_run(row, start) == start + timedelta(hours=48)


def test_accelerated_two_cycles(schedule, site, db):
    """Two 48-hour cycles with a simulated clock. This is not a real 96-hour observation."""
    clock = utcnow()
    for cycle in range(2):
        jobs = tick(db, clock)
        assert len(jobs) == 1 and tick(db, clock) == [], "a due run starts once"
        worker.process_one(db)
        assert tick(db, clock) == [] and schedule.last_outcome == "completed"
        assert schedule.next_run_at == clock + timedelta(hours=48)
        clock += timedelta(hours=48)
        assert jobs[0].requested_by == "scheduler", cycle
    # Ten days offline produce one run, not five.
    assert len(tick(db, clock + timedelta(days=10))) == 1


def test_blocked_target_puts_the_schedule_on_hold(schedule, site, db, login, world):
    site.routes["/"] = (429, {}, "slow down")
    tick(db)
    worker.process_one(db)
    later = utcnow() + timedelta(days=30)
    assert tick(db, later) == [] and schedule.hold_reason.startswith("BLOCKED_429")
    hits = len(site.hits)
    assert tick(db, later + timedelta(days=30)) == [] and len(site.hits) == hits
    assert db.scalar(select(Notification).where(Notification.kind == "schedule"))
    admin, url = login("admin"), org(world, f"/schedules/{schedule.id}")
    assert code(admin.post(url, {"action": "run_soon", "reason": "again"})) == "ON_HOLD"
    assert admin.post(url, {"action": "release", "reason": "Owner agreed"}).json()["hold_reason"] == ""


@pytest.mark.parametrize("case", ["expired", "kill", "emergency", "disabled", "busy"])
def test_schedule_obeys_every_control(schedule, target, site, db, case):
    if case == "expired":
        target.expires_at = utcnow()
    elif case == "kill":
        target.kill_switch = True
    elif case == "emergency":
        db.add(ControlFlag(name="emergency_stop", enabled=True))
    elif case == "disabled":
        schedule.enabled = False
    else:
        db.add(ScanJob(organisation_id=target.organisation_id, scope_id=target.id, profile="X", requested_by="x"))
    db.commit()
    assert tick(db) == [] and site.hits == []
    assert bool(schedule.hold_reason) is (case == "expired")


def test_repeated_failures_are_held(schedule, target, db):
    target.ports = [1]
    db.commit()
    clock = utcnow()
    for _ in range(3):
        clock += timedelta(hours=49)
        if tick(db, clock):
            worker.process_one(db)
    tick(db, clock)
    # The same outcome text three times still counts as three failures.
    assert schedule.hold_reason.startswith("3 runs in a row")


def test_schedule_api(world, login, target):
    admin = login("admin")
    url = org(world, "/schedules")
    body = {"scope_id": target.id, "profile": "LAB_ACTIVE_TEST"}
    made = admin.post(url, body)
    assert made.status_code == 201 and made.json()["interval_hours"] == 48
    assert code(admin.post(url, body)) == "DUPLICATE"
    assert admin.post(url, body | {"profile": "FULL_SCAN"}).status_code == 403
    assert admin.post(url, body | {"interval_hours": 0}).status_code == 422
    assert login("analyst").post(url, body).status_code == 403


# --- DNS ---


class DnsServer:
    """Answers from a table over UDP and counts questions."""

    def __init__(self, table):
        self.table, self.asked = table, []
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.address = f"127.0.0.1:{self.socket.getsockname()[1]}"
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                data, peer = self.socket.recvfrom(2048)
            except OSError:
                return
            query = dns.message.from_wire(data)
            name, kind = str(query.question[0].name), query.question[0].rdtype.name
            self.asked.append((name, kind))
            answer = dns.message.make_response(query)
            for owner, record_type, value in self.table.get((name, kind), self.table.get((name, "*"), [])):
                answer.answer.append(dns.rrset.from_text(owner, 60, "IN", record_type, value))
            if (name, "NX") in self.table:
                answer.set_rcode(3)
            self.socket.sendto(answer.to_wire(), peer)


@pytest.fixture
def dns_server(monkeypatch, target, db):
    server = DnsServer({
        ("shop.test.", "A"): [("shop.test.", "CNAME", "shop.d1.cloudfront.net."), ("shop.d1.cloudfront.net.", "A", "127.0.0.1")],
        ("shop.test.", "AAAA"): [("shop.test.", "CNAME", "shop.d1.cloudfront.net.")],
        ("shop.test.", "MX"): [("shop.test.", "MX", "10 mail.provider.test.")],
        ("old.test.", "*"): [("old.test.", "CNAME", "gone.azurewebsites.net.")], ("old.test.", "NX"): [],
    })  # fmt: skip
    monkeypatch.setattr(get_settings(), "dns_server", server.address)
    target.hosts = [{"host": h, "include_subdomains": False} for h in ("shop.test", "old.test")]
    db.commit()
    yield server
    server.socket.close()


def test_dns_observations(dns_server, target, db, site):
    from test_scanner import scan

    job = scan(db, target, resolver=lambda h, p: ["127.0.0.1"])
    assert job.status == "completed", job.stop_reason
    shop = db.scalar(select(Asset).where(Asset.canonical_identifier == "shop.test"))
    assert shop.attributes["cname"] == "shop.d1.cloudfront.net" and shop.attributes["cname_resolves"] is True
    kinds = set(db.scalars(select(Relationship.relationship_type).where(Relationship.source_asset_id == shop.id)))
    assert kinds == {"alias_of", "mail_handled_by"}
    # Names outside the scope are recorded but never asked about or contacted.
    assert {n for n, _ in dns_server.asked} == {"shop.test.", "old.test."}
    assert "cloudfront.net" not in " ".join(site.hosts)
    assert job.request_count == len(dns_server.asked) + len(site.hits)
    dangling = db.scalar(select(Finding).where(Finding.key == "dangling-cname"))
    assert dangling.title.startswith("old.test points to gone.azurewebsites.net")
    assert db.scalar(select(ThirdParty).where(ThirdParty.name == "Amazon CloudFront"))


def test_dns_failure_is_not_called_dangling(monkeypatch, target, db):
    from test_scanner import scan

    from app.discovery import dns_adapter

    monkeypatch.setattr(get_settings(), "dns_server", "127.0.0.1:9")
    monkeypatch.setattr(dns_adapter, "lookup", lambda n, t, s, result: setattr(result, "status", "Timeout"))
    from app.discovery import client

    monkeypatch.setattr(client, "lookup", dns_adapter.lookup)
    target.hosts = [{"host": "shop.test", "include_subdomains": False}]
    db.commit()
    scan(db, target, resolver=lambda h, p: ["127.0.0.1"])
    assert not db.scalar(select(Finding).where(Finding.key == "dangling-cname"))


def test_dns_needs_its_own_approval(dns_server, target, db):
    from test_scanner import scan

    target.allowed_categories = [c for c in target.allowed_categories if c != "dns_lookup"]
    db.commit()
    scan(db, target, resolver=lambda h, p: ["127.0.0.1"])
    assert dns_server.asked == []


# --- reports, views, services, notifications ---


def test_reports_state_their_limits(demo, login, db):
    admin = login("admin")
    for kind in ("executive", "vulnerability", "third-party", "threat", "choke-point"):
        body = admin.get(f"/organisations/{demo.id}/reports/{kind}").json()
        assert body["simulated"] is True and body["limitations"] and body["data_from"] <= body["data_to"], kind
        assert body["generated_by"] == "admin"
    text = json.dumps(admin.get(f"/organisations/{demo.id}/reports/threat").json())
    assert "does not identify an attacker" in text
    assert admin.get(f"/organisations/{demo.id}/reports/nope").status_code == 404
    csv = admin.get(f"/organisations/{demo.id}/findings.csv?kev=true").text.splitlines()
    assert all(line.startswith("SYNTHETIC,") for line in csv[1:]) and len(csv) > 3


def test_reports_work_on_an_empty_workspace(world, login):
    body = login("admin").get(org(world, "/reports/executive")).json()
    assert body["asset_count"] == 0 and "missing, failed or stale" in " ".join(body["limitations"])


def test_services_drive_criticality(demo, login, db):
    admin = login("admin")
    base = f"/organisations/{demo.id}"
    careers = db.scalar(select(Asset).where(Asset.display_name.like("%careers%")))
    made = admin.post(base + "/services", {"name": "Hiring", "criticality": "Critical"}).json()
    assert code(admin.post(base + "/services", {"name": "Hiring", "criticality": "Low"})) == "DUPLICATE"
    admin.post(f"{base}/services/{made['id']}/mapping", {"asset_id": careers.id, "reason": "Careers site"})
    node = next(n for n in admin.get(base + "/graph").json()["graph"]["nodes"] if n["id"] == careers.id)
    assert node["criticality"] == "Critical"
    admin.post(f"{base}/services/{made['id']}/mapping", {"asset_id": careers.id, "reason": "Undo", "mapped": False})
    assert next(s for s in admin.get(base + "/services").json() if s["name"] == "Hiring")["assets"] == []


def test_saved_views_are_private(demo, login):
    analyst, admin = login("analyst"), login("admin")
    url = f"/organisations/{demo.id}/views"
    body = {"resource": "findings", "name": "Mine", "query": "kev=true", "hidden_columns": ["ticket"]}
    first = analyst.post(url, body).json()["id"]
    assert analyst.post(url, body | {"query": "kev=false"}).json()["id"] == first
    assert analyst.get(url + "?resource=findings").json()[0]["query"] == "kev=false"
    assert admin.get(url + "?resource=findings").json() == []
    headers = {"X-CSRF-Token": admin.csrf}
    assert admin.client.delete(f"/api/v1{url}/{first}", headers=headers).status_code == 404
    assert analyst.client.delete(f"/api/v1{url}/{first}", headers={"X-CSRF-Token": analyst.csrf}).status_code == 204


def test_notifications_and_feed_api(demo, login):
    admin = login("admin")
    url = f"/organisations/{demo.id}/notifications"
    count = len(admin.get(url).json())
    assert count and admin.post(url + "/acknowledge").json() == {"acknowledged": count} and admin.get(url).json() == []
    assert code(admin.post("/feeds/nvd", {})) == "FEED_REJECTED"
    states = {f["id"]: f for f in admin.get("/feeds").json()}
    assert (
        states["nvd"]["status"] == "failed"
        and states["nvd"]["last_success_at"]
        and states["kev"]["status"] in ("ok", "stale")
    )


def test_large_graph_stays_fast(demo, db):
    import time

    graph = toy([(f"n{i}", f"n{i + 1}") for i in range(1500)], {"S": "n5"}, [f"n{i}" for i in range(0, 1500, 10)])
    started = time.monotonic()
    assert g.choke_points(graph)["path_count"] == 1
    assert time.monotonic() - started < 20
    assert db.scalar(select(func.count()).select_from(GraphSnapshot)) == 0
