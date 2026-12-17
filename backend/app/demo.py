"""Synthetic demonstration workspace.

The organisation, hosts, vendors and indicators are invented and use reserved example names. Only the inputs are
written here. Findings, risk, matches, paths and choke points are computed by the same code as real data.
"""

import json
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import ROOT
from .db import utcnow
from .discovery.environment import classify_environment
from .discovery.fingerprint import PageSignals, fingerprint
from .importers import import_indicators
from .intel import feeds
from .intel.refresh import refresh
from .models import (
    Asset,
    BusinessService,
    FeedState,
    Organisation,
    ScanJob,
    ServiceMapping,
    new_id,
)
from .store import save_evidence, upsert_asset, upsert_endpoint, upsert_relationship, upsert_technology

NAME = "Synthetic Demo"
FIXTURES = ROOT / "data" / "fixtures"

# host, title, response headers, script URLs, declared package versions
SITES: list[tuple[str, str, dict[str, str], list[str], dict[str, str]]] = [
    ("www.meridianbank.example", "Meridian Bank", {"server": "nginx/1.18.0 (Debian)"},
     ["https://static.edgecdn.example/jquery/3.4.1/jquery.min.js"], {"nginx": "1.18.0-6.1+deb11u3"}),
    ("netbanking.meridianbank.example", "Net banking", {"server": "nginx/1.18.0", "x-powered-by": "PHP/7.3.9"},
     ["https://static.edgecdn.example/jquery/3.4.1/jquery.min.js"], {}),
    ("pay.meridianbank.example", "Payments", {"server": "nginx/1.25.5"}, [], {}),
    ("api.meridianbank.example", "API gateway", {"server": "nginx/1.22.0"}, [], {}),
    ("uat.meridianbank.example", "Loans UAT environment", {"server": "Apache/2.4.49 (Unix) OpenSSL/1.1.1j"},
     ["/js/jquery-1.11.3.min.js"], {}),
    ("onboarding.meridianbank.example", "Open an account", {"server": "Apache/2.4.62 (Win64)",
     "x-powered-by": "PHP/8.2.12"}, ["https://cdn.onboardly.example/sdk.js"], {}),
    ("careers.meridianbank.example", "Careers", {"server": "Apache"}, [], {}),
]  # fmt: skip
SERVICES = [
    ("Net banking", "Critical", "High", "High", ["netbanking", "api"]),
    ("Payments", "Critical", "High", "High", ["pay"]),
    ("Customer onboarding", "High", "High", "Medium", ["onboarding"]),
    ("Loan origination", "Medium", "Medium", "Medium", ["loans-db"]),
]
CALLS = [
    ("netbanking", "api"),
    ("pay", "api"),
    ("onboarding", "api"),
    ("uat", "loans-db"),
    ("api", "loans-db"),
]
THIRD_PARTY_HOSTS = [
    ("pay", "gateway.paysetu.example", "depends_on"),
    ("netbanking", "gateway.paysetu.example", "depends_on"),
    ("onboarding", "verify.kycbridge.example", "depends_on"),
    ("api", "verify.kycbridge.example", "depends_on"),
    ("www", "crm.crmcloud.example", "references_script"),
]
INDICATORS = [
    ("domain", "meridianbank-secure.example", "phishing", "provider_alert", "High"),
    ("domain", "meridlanbank.example", "phishing", "unverified_claim", "Medium"),
    (
        "url",
        "hxxps://uat.meridianbank[.]example/upload/a.php",
        "malware_infrastructure",
        "unverified_claim",
        "Low",
    ),
    ("ip", "203.0.113.20", "malicious_ip", "provider_alert", "Medium"),
    ("domain", "unrelated-shop.example", "malicious_domain", "provider_alert", "High"),
]


def load_recorded_feeds(db: Session) -> None:
    """Use recorded official records only when no live import exists."""
    files = {"nvd": "nvd.json", "kev": "kev.json", "epss": "epss.csv", "debian": "debian-tracker.json"}
    for name, filename in files.items():
        if db.get(FeedState, name) is None:
            text = (FIXTURES / "feeds" / filename).read_text(encoding="utf-8")
            feeds.ingest(db, name, text, f"Recorded extract: data/fixtures/feeds/{filename}")


def seed_demo(db: Session) -> Organisation:
    """Idempotent. Creates the workspace once and then only recomputes it."""
    load_recorded_feeds(db)
    org = db.scalar(select(Organisation).where(Organisation.name == NAME))
    if org is not None:
        refresh(db, org.id)
        return org
    org = Organisation(
        id=new_id(),
        name=NAME,
        data_mode="SYNTHETIC",
        description="An invented bank for demonstrations. No host, vendor or indicator here is real.",
    )
    db.add(org)
    now = utcnow() - timedelta(minutes=5)
    job = ScanJob(
        id=new_id(), organisation_id=org.id, profile="SYNTHETIC_FIXTURE", status="completed", requested_by="local-cli",
        started_at=now, finished_at=now, result={"dataset": NAME, "imported": len(SITES), "rejected": []},
    )  # fmt: skip
    db.add(job)
    db.flush()

    def evidence(kind: str, reference: str, content: Any) -> Any:
        return save_evidence(
            db, organisation_id=org.id, scan_job_id=job.id, evidence_type=kind, source_name=f"fixture:{kind}",
            source_reference=reference, collector="synthetic-fixture/1.0", source_class="SIMULATED",
            content=content if isinstance(content, str) else json.dumps(content, indent=2), at=now,
        )  # fmt: skip

    def asset(kind: str, name: str, proof: Any, attributes: dict[str, Any], owner: str = "attributed") -> Asset:
        return upsert_asset(
            db, organisation_id=org.id, asset_type=kind, identifier=name, evidence=proof, attributes=attributes,
            confidence="High", live=owner == "attributed", ownership_status=owner, ownership_confidence="High",
        )  # fmt: skip

    def link(a: Asset, b: Asset, proof: Any, kind: str, basis: str = "observed") -> None:
        upsert_relationship(
            db, a, b, proof, kind=kind, basis=basis, confidence="High" if basis == "observed" else "Medium"
        )

    proof = evidence("public_seed_record", "fixture:registry", "Domain meridianbank.example (invented)")
    root = asset("domain", "meridianbank.example", proof, {"description": "Invented bank domain"})
    sites: dict[str, Asset] = {}
    for index, (host, title, headers, scripts, packages) in enumerate(SITES):
        url = f"https://{host}"
        lines = [
            f"GET {url}/",
            "Status: 200",
            *(f"{k}: {v}" for k, v in headers.items()),
            "",
            f"<title>{title}</title>",
        ]
        proof = evidence("http_response", url + "/", "\n".join(lines))
        external = [s.split("/")[2] for s in scripts if s.startswith("http")]
        missing = ["content-security-policy"] if index % 2 else []
        site = asset("web_application", url, proof, {
            "status": 200, "title": title, "server": headers.get("server", ""), "packages": packages,
            "missing_security_headers": missing, "scripts_without_integrity": sorted(set(external)),
        })  # fmt: skip
        label = classify_environment(host, title)
        site.environment, site.environment_confidence = label["environment"], label["confidence"]
        site.environment_signals = label["signals"]
        site.environment_basis = "inferred" if label["signals"] else "unknown"
        sites[host.split(".")[0]] = site
        link(site, root, proof, "related_to")
        address = "203.0.113.20" if index < 3 else f"203.0.113.{30 + index}"
        ip = asset("ip_address", address, proof, {"family": 4, "shared_hosting": index < 3, "asn": 64500,
                                                  "as_name": "Example hosting (reserved ASN)"})  # fmt: skip
        link(site, ip, proof, "hosted_on")
        for match in fingerprint(PageSignals(headers=headers, script_urls=scripts)):
            upsert_technology(db, site, proof, match)
        for name in set(external):
            link(
                site,
                asset("external_host", name, proof, {}, "third_party_candidate"),
                proof,
                "references_script",
            )
        upsert_endpoint(
            db, site, proof, method="GET", path="/", basis="observed", source="crawl", response_status=200,
            content_type="text/html", authentication="not_observed",
        )  # fmt: skip
    proof = evidence("api_specification", "fixture:api", {"paths": ["/v1/accounts", "/v1/transfers"]})
    for path in ("/v1/accounts", "/v1/transfers"):
        upsert_endpoint(db, sites["api"], proof, method="GET", path=path, basis="documented", source="openapi",
                        api_type="REST", api_version="v1", authentication="documented")  # fmt: skip
    proof = evidence("architecture_note", "fixture:architecture", "Invented service dependencies")
    sites["loans-db"] = asset("internal_service", "loans-service", proof, {"description": "Invented internal service"})
    for a, b in CALLS:
        link(sites[a], sites[b], proof, "calls", "inferred")
    for site_name, host, kind in THIRD_PARTY_HOSTS:
        other = asset("external_host", host, proof, {}, "third_party_candidate")
        link(sites[site_name], other, proof, kind)
    expired = asset("certificate", "serial:0badc0de", proof, {
        "issuer": "CN=Example CA", "names": ["old.meridianbank.example"], "not_before": "2025-01-01T00:00:00+00:00",
        "not_after": "2026-01-01T00:00:00+00:00",
    })  # fmt: skip
    link(expired, root, proof, "certificate_names")
    alias = asset("subdomain", "promo.meridianbank.example", proof, {
        "cname": "promo-2024.edgecdn.example", "cname_resolves": False, "dns_status": "NXDOMAIN",
    })  # fmt: skip
    link(
        alias,
        asset("external_host", "promo-2024.edgecdn.example", proof, {}, "third_party_candidate"),
        proof,
        "alias_of",
    )

    for name, criticality, sensitivity, availability, members in SERVICES:
        service = BusinessService(
            id=new_id(), organisation_id=org.id, name=name, criticality=criticality, data_sensitivity=sensitivity,
            availability=availability, owner="Invented team", notes="Synthetic service",
        )  # fmt: skip
        db.add(service)
        db.flush()
        for member in members:
            db.add(ServiceMapping(service_id=service.id, asset_id=sites[member].id, reason="Synthetic mapping",
                                  mapped_by="local-cli"))  # fmt: skip
    seen = now.date().isoformat()
    until = (now + timedelta(days=60)).date().isoformat()
    records = [
        {"type": kind, "value": value, "category": category, "claim_status": claim, "confidence": level,
         "first_seen": seen, "last_seen": seen, "expires": until, "reference": "fixture:indicators"}
        for kind, value, category, claim, level in INDICATORS
    ]  # fmt: skip
    import_indicators(
        db,
        org,
        json.dumps({"source_name": "Synthetic feed", "source_class": "SIMULATED", "indicators": records}),
        "local-cli",
    )
    refresh(db, org.id)
    return org
