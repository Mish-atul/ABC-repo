"""Relational source of truth. Every domain row is owned by one organisation (workspace)."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from .db import UTCDateTime, utcnow


def new_id() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON, datetime: UTCDateTime()}


class Row(Base):
    __abstract__ = True
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


def org_fk() -> Mapped[str]:
    return mapped_column(ForeignKey("organisations.id"), index=True)


class Organisation(Row):
    __tablename__ = "organisations"
    name: Mapped[str] = mapped_column(String(200), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    # LOCAL_LAB or PUBLIC_SEED: drives the operating-mode banner and never mixes in one workspace.
    data_mode: Mapped[str] = mapped_column(String(30))


class User(Row):
    __tablename__ = "users"
    username: Mapped[str] = mapped_column(String(100), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    role: Mapped[str] = mapped_column(String(40))
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class Membership(Base):
    __tablename__ = "memberships"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(ForeignKey("organisations.id"), primary_key=True)


class UserSession(Row):
    __tablename__ = "user_sessions"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime]
    reauth_at: Mapped[datetime | None]


class LoginFailure(Row):
    __tablename__ = "login_failures"
    key: Mapped[str] = mapped_column(String(200), index=True)


class Scope(Row):
    __tablename__ = "scopes"
    organisation_id: Mapped[str] = org_fk()
    name: Mapped[str] = mapped_column(String(200))
    scope_type: Mapped[str] = mapped_column(String(40))
    # [{"host": "127.0.0.1", "include_subdomains": false}]
    hosts: Mapped[list[Any]]
    approved_ips: Mapped[list[Any]] = mapped_column(default=list)
    ports: Mapped[list[Any]] = mapped_column(default=list)
    url_prefixes: Mapped[list[Any]] = mapped_column(default=list)
    prohibited_paths: Mapped[list[Any]] = mapped_column(default=list)
    allowed_methods: Mapped[list[Any]] = mapped_column(default=list)
    allowed_categories: Mapped[list[Any]] = mapped_column(default=list)
    max_requests_per_job: Mapped[int] = mapped_column(Integer, default=100)
    max_requests_per_day: Mapped[int] = mapped_column(Integer, default=1000)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=1)
    min_delay_ms: Mapped[int] = mapped_column(Integer, default=100)
    max_depth: Mapped[int] = mapped_column(Integer, default=2)
    # UTC "HH:MM"; both empty means any time.
    window_start: Mapped[str] = mapped_column(String(5), default="")
    window_end: Mapped[str] = mapped_column(String(5), default="")
    starts_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    authorising_contact: Mapped[str] = mapped_column(String(200), default="")
    authorisation_reference: Mapped[str] = mapped_column(String(200), default="")
    status: Mapped[str] = mapped_column(String(20), default="active")
    kill_switch: Mapped[bool] = mapped_column(Boolean, default=False)


class ControlFlag(Base):
    """Global switches. `emergency_stop` is the only one today."""

    __tablename__ = "control_flags"
    name: Mapped[str] = mapped_column(String(50), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class ScanJob(Row):
    __tablename__ = "scan_jobs"
    __table_args__ = (UniqueConstraint("organisation_id", "idempotency_key"),)
    organisation_id: Mapped[str] = org_fk()
    scope_id: Mapped[str | None] = mapped_column(ForeignKey("scopes.id"), index=True)
    profile: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    control: Mapped[str] = mapped_column(String(10), default="run")
    requested_by: Mapped[str] = mapped_column(String(100))
    retry_of: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id"))
    idempotency_key: Mapped[str | None] = mapped_column(String(100))
    # Frozen copy of what the operator approved; the live scope is still re-read per request.
    scope_snapshot: Mapped[dict[str, Any]] = mapped_column(default=dict)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    heartbeat_at: Mapped[datetime | None]
    request_count: Mapped[int] = mapped_column(Integer, default=0)
    error_count: Mapped[int] = mapped_column(Integer, default=0)
    blocked_count: Mapped[int] = mapped_column(Integer, default=0)
    status_histogram: Mapped[dict[str, Any]] = mapped_column(default=dict)
    result: Mapped[dict[str, Any]] = mapped_column(default=dict)
    stop_reason: Mapped[str] = mapped_column(Text, default="")
    synthetic_lab: Mapped[bool] = mapped_column(Boolean, default=False)


class ScanEvent(Row):
    __tablename__ = "scan_events"
    scan_job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    kind: Mapped[str] = mapped_column(String(40))
    message: Mapped[str] = mapped_column(Text)


class ScanSnapshot(Row):
    """State observed by one scan, plus its difference from the previous complete scan."""

    __tablename__ = "scan_snapshots"
    organisation_id: Mapped[str] = org_fk()
    scan_job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), unique=True)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id"), index=True)
    profile: Mapped[str] = mapped_column(String(40))
    partial: Mapped[bool] = mapped_column(Boolean)
    baseline_job_id: Mapped[str | None] = mapped_column(String(32))
    state: Mapped[dict[str, Any]]
    changes: Mapped[list[Any]] = mapped_column(default=list)


class Evidence(Row):
    __tablename__ = "evidence"
    organisation_id: Mapped[str] = org_fk()
    scan_job_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    evidence_type: Mapped[str] = mapped_column(String(50))
    source_name: Mapped[str] = mapped_column(String(200))
    source_reference: Mapped[str] = mapped_column(Text)
    collector: Mapped[str] = mapped_column(String(100))
    # LOCAL_LAB | PUBLIC_SOURCE | SIMULATED | LIVE_AUTHORISED
    source_class: Mapped[str] = mapped_column(String(30))
    collected_at: Mapped[datetime]
    content: Mapped[str] = mapped_column(Text)
    content_hash: Mapped[str] = mapped_column(String(64))
    redactions: Mapped[int] = mapped_column(Integer, default=0)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)


class Asset(Row):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("organisation_id", "asset_type", "canonical_identifier"),
        Index("ix_assets_org_seen", "organisation_id", "last_seen_at"),
    )
    organisation_id: Mapped[str] = org_fk()
    asset_type: Mapped[str] = mapped_column(String(40))
    canonical_identifier: Mapped[str] = mapped_column(String(500))
    display_name: Mapped[str] = mapped_column(String(500))
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    lifecycle_status: Mapped[str] = mapped_column(String(40), default="newly_discovered")
    missed_scans: Mapped[int] = mapped_column(Integer, default=0)
    environment: Mapped[str] = mapped_column(String(20), default="Unknown")
    environment_basis: Mapped[str] = mapped_column(String(20), default="unknown")
    environment_confidence: Mapped[str] = mapped_column(String(20), default="Unverified")
    environment_signals: Mapped[list[Any]] = mapped_column(default=list)
    ownership_status: Mapped[str] = mapped_column(String(30), default="candidate")
    ownership_confidence: Mapped[str] = mapped_column(String(20), default="Unverified")
    criticality: Mapped[str] = mapped_column(String(20), default="Not set")
    source_class: Mapped[str] = mapped_column(String(30))
    live_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    merged_into_id: Mapped[str | None] = mapped_column(ForeignKey("assets.id"))


class AssetObservation(Row):
    __tablename__ = "asset_observations"
    __table_args__ = (UniqueConstraint("asset_id", "scan_job_id", "source_name", "observation_hash"),)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    scan_job_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    source_name: Mapped[str] = mapped_column(String(200))
    observed_value: Mapped[dict[str, Any]]
    observation_hash: Mapped[str] = mapped_column(String(64))
    observed_at: Mapped[datetime]
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))
    confidence: Mapped[str] = mapped_column(String(20))


class Endpoint(Row):
    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("asset_id", "method", "path"),)
    organisation_id: Mapped[str] = org_fk()
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(1000))
    parameter_names: Mapped[list[Any]] = mapped_column(default=list)
    api_type: Mapped[str] = mapped_column(String(20), default="unknown")
    api_version: Mapped[str] = mapped_column(String(30), default="")
    content_type: Mapped[str] = mapped_column(String(100), default="")
    response_status: Mapped[int | None]
    authentication: Mapped[str] = mapped_column(String(20), default="unknown")
    documentation_reference: Mapped[str] = mapped_column(String(1000), default="")
    # observed (a response was seen) | documented (spec) | inferred (string in a script)
    basis: Mapped[str] = mapped_column(String(20))
    discovery_source: Mapped[str] = mapped_column(String(50))
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))


class TechnologyFingerprint(Row):
    __tablename__ = "technologies"
    __table_args__ = (UniqueConstraint("asset_id", "product", "version", "rule_id"),)
    organisation_id: Mapped[str] = org_fk()
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    product_raw: Mapped[str] = mapped_column(String(300))
    product: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(50))
    version: Mapped[str] = mapped_column(String(60), default="")
    version_status: Mapped[str] = mapped_column(String(20))  # exact | range | version_unknown
    rule_id: Mapped[str] = mapped_column(String(80))
    confidence: Mapped[str] = mapped_column(String(20))
    conflict: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))


class Relationship(Row):
    __tablename__ = "relationships"
    __table_args__ = (UniqueConstraint("source_asset_id", "target_asset_id", "relationship_type"),)
    organisation_id: Mapped[str] = org_fk()
    source_asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    target_asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    relationship_type: Mapped[str] = mapped_column(String(50))
    basis: Mapped[str] = mapped_column(String(20))  # observed | inferred
    confidence: Mapped[str] = mapped_column(String(20))
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]


class AnalystNote(Row):
    __tablename__ = "analyst_notes"
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    author: Mapped[str] = mapped_column(String(100))
    body: Mapped[str] = mapped_column(Text)


class AuditEvent(Row):
    __tablename__ = "audit_events"
    organisation_id: Mapped[str | None] = mapped_column(ForeignKey("organisations.id"), index=True)
    actor: Mapped[str] = mapped_column(String(100), index=True)
    actor_type: Mapped[str] = mapped_column(String(20))  # human | worker
    action: Mapped[str] = mapped_column(String(60), index=True)
    object_type: Mapped[str] = mapped_column(String(40))
    object_id: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(20))  # success | denied | failure
    summary: Mapped[str] = mapped_column(Text)
    reason: Mapped[str] = mapped_column(Text, default="")
    correlation_id: Mapped[str] = mapped_column(String(40), index=True)


class ServiceHeartbeat(Base):
    __tablename__ = "service_heartbeats"
    name: Mapped[str] = mapped_column(String(50), primary_key=True)
    at: Mapped[datetime]
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
