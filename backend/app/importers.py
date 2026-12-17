"""Passive importers. They parse documents supplied by an operator and never open a network connection."""

import json
from datetime import UTC, date, datetime, time
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy.orm import Session

from .db import utcnow
from .discovery.parsers import SpecError, parse_openapi
from .models import Asset, Organisation, ScanEvent, ScanJob, new_id
from .normalise import InvalidTarget, normalise_host, parse_ip, parse_url, path_template
from .store import save_evidence, upsert_asset, upsert_endpoint, upsert_relationship

Confidence = Literal["High", "Medium", "Low", "Unverified"]
HOST_TYPES = {"domain", "subdomain"}


class ImportRejected(ValueError):
    """The document cannot be imported; nothing was written."""


class SeedRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["domain", "subdomain", "web_application", "mobile_application", "third_party"]
    value: str = Field(min_length=1, max_length=500)
    description: str = Field("", max_length=1000)
    source_name: str = Field(min_length=3, max_length=200)
    source_url: str = Field(min_length=8, max_length=1000)
    collected_on: date
    source_reliability: Literal["authoritative", "reliable", "unassessed"] = "unassessed"
    confidence: Confidence = "Unverified"
    # Only these relationship kinds can be asserted by a public document.
    related_to: str | None = Field(None, max_length=500)

    @field_validator("source_url")
    @classmethod
    def _source(cls, value: str) -> str:
        if not value.startswith(("https://", "http://", "fixture:")):
            raise ValueError("must be an http(s) URL or fixture: reference")
        return value

    @field_validator("collected_on")
    @classmethod
    def _not_future(cls, value: date) -> date:
        if value > utcnow().date():
            raise ValueError("collection date is in the future")
        return value


class SeedDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dataset: str = Field(min_length=3, max_length=200)
    source_class: Literal["PUBLIC_SOURCE", "SIMULATED"]
    records: list[dict[str, Any]] = Field(min_length=1, max_length=2000)


def _load(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ImportRejected("The file is not valid JSON") from exc


def _job(db: Session, org: Organisation, actor: str, result: dict[str, Any]) -> ScanJob:
    """Passive imports appear in job history with zero requests and no scope."""
    now = utcnow()
    job = ScanJob(
        id=new_id(),
        organisation_id=org.id,
        scope_id=None,
        profile="PASSIVE_IMPORT",
        status="completed",
        requested_by=actor,
        started_at=now,
        finished_at=now,
        result=result,
        synthetic_lab=org.data_mode == "LOCAL_LAB",
    )
    db.add(job)
    db.flush()
    return job


def _finish(db: Session, job: ScanJob, result: dict[str, Any]) -> dict[str, Any]:
    job.result = result
    summary = (
        f"Imported {result['imported']} records, rejected {len(result['rejected'])}. No traffic was sent."
    )
    db.add(ScanEvent(scan_job_id=job.id, kind="completed", message=summary))
    return {"job_id": job.id, **result}


def _identifier(kind: str, value: str) -> str:
    if kind in HOST_TYPES:
        if parse_ip(value):
            raise InvalidTarget("An IP address is not a domain")
        return normalise_host(value)
    if kind == "web_application":
        return parse_url(value).origin
    return " ".join(value.split())


def import_seed(db: Session, org: Organisation, text: str, actor: str) -> dict[str, Any]:
    try:
        document = SeedDocument.model_validate(_load(text))
    except ValidationError as exc:
        first = exc.errors()[0]
        raise ImportRejected(f"{'.'.join(map(str, first['loc']))}: {first['msg']}") from exc
    if org.data_mode == "LOCAL_LAB" and document.source_class == "PUBLIC_SOURCE":
        raise ImportRejected("Public-source records cannot be imported into the local lab workspace")

    job = _job(db, org, actor, {})
    rejected: list[dict[str, Any]] = []
    assets: dict[str, Asset] = {}
    links: list[tuple[SeedRecord, Asset, Any]] = []
    for index, raw in enumerate(document.records):
        try:
            record = SeedRecord.model_validate(raw)
            identifier = _identifier(record.type, record.value)
        except ValidationError as exc:
            first = exc.errors()[0]
            reason = f"{'.'.join(map(str, first['loc']))}: {first['msg']}"
            rejected.append({"index": index, "reason": reason})
            continue
        except InvalidTarget as exc:
            rejected.append({"index": index, "reason": str(exc)})
            continue
        at = datetime.combine(record.collected_on, time(), UTC)
        evidence = save_evidence(
            db,
            organisation_id=org.id,
            scan_job_id=job.id,
            evidence_type="public_seed_record",
            source_name=record.source_name,
            source_reference=record.source_url,
            collector="seed-import/0.1",
            source_class=document.source_class,
            content=record.model_dump_json(indent=2),
            at=at,
        )
        asset = upsert_asset(
            db,
            organisation_id=org.id,
            asset_type=record.type,
            identifier=identifier,
            evidence=evidence,
            attributes={
                "description": record.description,
                "source_reliability": record.source_reliability,
                "collection": "manual",
            },
            confidence=record.confidence,
            ownership_status="third_party_candidate" if record.type == "third_party" else "candidate",
            ownership_confidence=record.confidence,
        )
        assets[identifier] = asset
        if record.related_to:
            links.append((record, asset, evidence))
    for record, asset, evidence in links:
        target = assets.get((record.related_to or "").strip().lower())
        if target and target.id != asset.id:
            upsert_relationship(
                db, asset, target, evidence, kind="related_to", basis="observed", confidence=record.confidence
            )
    if not assets:
        raise ImportRejected("No valid records: " + "; ".join(r["reason"] for r in rejected[:3]))
    return _finish(
        db,
        job,
        {
            "dataset": document.dataset,
            "imported": len(document.records) - len(rejected),
            "rejected": rejected,
        },
    )


def _ct_time(value: Any) -> datetime:
    parsed = datetime.fromisoformat(str(value))
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def import_certificates(db: Session, org: Organisation, text: str, actor: str) -> dict[str, Any]:
    """Certificate Transparency JSON in crt.sh export format, downloaded separately by an analyst.

    A name on a certificate is a lead. It never becomes an attributed asset by itself.
    """
    rows = _load(text)
    if not isinstance(rows, list) or not rows or len(rows) > 5000:
        raise ImportRejected("Expected a JSON list of 1 to 5000 certificate entries")
    job = _job(db, org, actor, {})
    source_class = "SIMULATED" if org.data_mode == "LOCAL_LAB" else "PUBLIC_SOURCE"
    rejected, imported = [], 0
    for index, row in enumerate(rows):
        try:
            names = {n.strip().lower() for n in str(row["name_value"]).splitlines() if n.strip()}
            not_before, not_after = _ct_time(row["not_before"]), _ct_time(row["not_after"])
            serial = str(row.get("serial_number") or row["id"])[:100]
            issuer = str(row["issuer_name"])[:300]
        except (KeyError, TypeError, ValueError):
            rejected.append({"index": index, "reason": "Missing or malformed certificate fields"})
            continue
        evidence = save_evidence(
            db,
            organisation_id=org.id,
            scan_job_id=job.id,
            evidence_type="certificate_transparency",
            source_name="Certificate Transparency export",
            source_reference=f"crt.sh id {row.get('id', 'unknown')}",
            collector="ct-import/0.1",
            source_class=source_class,
            content=json.dumps(
                {"names": sorted(names), "issuer": issuer, "serial": serial}
                | {"not_before": not_before.isoformat(), "not_after": not_after.isoformat()},
                indent=2,
            ),
            at=utcnow(),
        )
        certificate = upsert_asset(
            db,
            organisation_id=org.id,
            asset_type="certificate",
            identifier=f"serial:{serial}",
            evidence=evidence,
            attributes={
                "issuer": issuer,
                "names": sorted(names)[:100],
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
            },
            confidence="Medium",
            display_name=str(row.get("common_name") or sorted(names)[0])[:500],
        )
        imported += 1
        for name in sorted(names)[:200]:
            try:
                host = normalise_host(name.removeprefix("*."))
            except InvalidTarget:
                continue
            if parse_ip(host):
                continue
            target = upsert_asset(
                db,
                organisation_id=org.id,
                asset_type="domain" if host.count(".") == 1 else "subdomain",
                identifier=host,
                evidence=evidence,
                attributes={"seen_on_certificate": True},
                confidence="Low",
            )
            upsert_relationship(
                db,
                certificate,
                target,
                evidence,
                kind="certificate_names",
                basis="observed",
                confidence="Medium",
            )
    if not imported:
        raise ImportRejected("No valid certificate entries were found")
    return _finish(
        db, job, {"dataset": "Certificate Transparency", "imported": imported, "rejected": rejected}
    )


def import_openapi(db: Session, org: Organisation, asset: Asset, text: str, actor: str) -> dict[str, Any]:
    """Attach documented operations from a supplied OpenAPI/Swagger JSON file to a web application."""
    try:
        operations = parse_openapi(text)
    except SpecError as exc:
        raise ImportRejected(str(exc)) from exc
    if not operations:
        raise ImportRejected("The specification documents no operations")
    job = _job(db, org, actor, {})
    evidence = save_evidence(
        db,
        organisation_id=org.id,
        scan_job_id=job.id,
        evidence_type="api_specification",
        source_name="Supplied API specification",
        source_reference=f"Uploaded for {asset.canonical_identifier}",
        collector="openapi-import/0.1",
        source_class=asset.source_class,
        content=text,
        at=utcnow(),
    )
    for op in operations:
        upsert_endpoint(
            db,
            asset,
            evidence,
            method=op["method"],
            path=path_template(op["path"]),
            basis="documented",
            source="openapi_upload",
            parameters=op["parameters"],
            api_type="REST",
            api_version=op["version"],
            authentication=op["authentication"],
            documentation_reference="Uploaded specification",
        )
    return _finish(db, job, {"dataset": "API specification", "imported": len(operations), "rejected": []})
