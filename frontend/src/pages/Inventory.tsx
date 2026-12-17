import { Link } from "react-router";
import { type Column, ListPage } from "../components/ListPage";
import { EvidenceLink, Status, Tag, Time } from "../components/ui";
import type { AuditEvent, Endpoint, Evidence, Technology } from "../lib/api";
import { label } from "../lib/format";

export const AUTHENTICATION_NOTE =
  "“Not observed” means one request was answered without a challenge. It does not prove that authentication is missing.";

export const endpointColumns: Column<Endpoint>[] = [
  { key: "method", title: "Method", sort: "method", render: (e) => <span className="mono">{e.method === "ANY" ? "Unknown" : e.method}</span> },
  {
    key: "path",
    title: "Path",
    sort: "path",
    render: (e) => (
      <>
        <span className="mono">{e.path}</span>
        {e.parameter_names.length > 0 && <div className="small muted wrap">Parameters: {e.parameter_names.join(", ")}</div>}
      </>
    ),
  },
  { key: "asset", title: "Parent asset", render: (e) => <Link to={`/assets/${e.asset_id}`} className="mono">{e.asset_name}</Link> },
  { key: "basis", title: "Basis", sort: "basis", render: (e) => <Status value={e.basis} /> },
  { key: "type", title: "API type", sort: "api_type", render: (e) => (e.api_type === "unknown" ? <span className="muted">Unknown</span> : `${e.api_type} ${e.api_version}`) },
  { key: "status", title: "Response", sort: "response_status", numeric: true, render: (e) => e.response_status ?? <span className="muted">None seen</span> },
  { key: "auth", title: "Authentication", render: (e) => label(e.authentication) },
  { key: "source", title: "Found by", render: (e) => label(e.discovery_source) },
  { key: "seen", title: "Last seen", sort: "last_seen_at", render: (e) => <Time value={e.last_seen_at} age /> },
  { key: "evidence", title: "Evidence", render: (e) => <EvidenceLink id={e.evidence_id} text="View" /> },
];

export function EndpointsPage() {
  return (
    <ListPage<Endpoint>
      title="Endpoints and APIs"
      intro={<>Observed routes answered a request. Documented routes come from a specification. Inferred routes are only text found in a script or form. {AUTHENTICATION_NOTE}</>}
      resource="endpoints"
      columns={endpointColumns}
      searchLabel="Search path"
      defaultSort="path"
      exportable
      filters={[
        { name: "basis", title: "Basis", options: ["observed", "documented", "inferred"] },
        { name: "method", title: "Method", options: ["GET", "POST", "PUT", "PATCH", "DELETE", "ANY"] },
        { name: "api_type", title: "API type", options: ["REST", "GraphQL", "SOAP", "unknown"] },
        { name: "authentication", title: "Authentication", options: ["observed", "not_observed", "documented", "not_documented", "unknown"] },
      ]}
      empty="No endpoints are stored. They are found by lab scans or imported from an API specification."
    />
  );
}

export const technologyColumns: Column<Technology>[] = [
  {
    key: "product",
    title: "Product",
    sort: "product",
    render: (t) => (
      <>
        {t.product}
        {t.conflict && <div className="small">Conflicting versions seen</div>}
      </>
    ),
  },
  {
    key: "version",
    title: "Version",
    sort: "version",
    render: (t) =>
      t.version_status === "version_unknown" ? (
        <span className="muted">Unknown</span>
      ) : (
        <>
          <span className="mono">{t.version}</span> {t.version_status === "range" && <Tag>range</Tag>}
        </>
      ),
  },
  { key: "category", title: "Category", sort: "category", render: (t) => t.category },
  { key: "asset", title: "Asset", render: (t) => <Link to={`/assets/${t.asset_id}`} className="mono">{t.asset_name}</Link> },
  { key: "confidence", title: "Confidence", sort: "confidence", render: (t) => <Status value={t.confidence} /> },
  { key: "rule", title: "Rule and match", render: (t) => <><span className="mono">{t.rule_id}</span><div className="small muted wrap">{t.product_raw}</div></> },
  { key: "seen", title: "Last seen", sort: "last_seen_at", render: (t) => <Time value={t.last_seen_at} age /> },
  { key: "evidence", title: "Evidence", render: (t) => <EvidenceLink id={t.evidence_id} text="View" /> },
];

export function TechnologiesPage() {
  return (
    <ListPage<Technology>
      title="Technologies"
      intro="Products detected by fixed rules. A version appears only when the evidence states one; a range is what the product reported, not an installed version."
      resource="technologies"
      columns={technologyColumns}
      searchLabel="Search product or version"
      defaultSort="product"
      filters={[
        { name: "category", title: "Category", options: ["Web server", "Framework", "CMS", "Language/runtime", "JavaScript library", "CDN/WAF", "Analytics"] },
        { name: "version_status", title: "Version", options: ["exact", "range", "version_unknown"] },
        { name: "confidence", title: "Confidence", options: ["High", "Medium", "Low"] },
      ]}
      empty="No technology has been detected. Detections come from scans, not from public seed records."
    />
  );
}

export function EvidencePage() {
  return (
    <ListPage<Evidence>
      title="Evidence"
      intro="What each conclusion rests on. Secrets are redacted before storage, and opening a record is written to the audit trail."
      resource="evidence"
      searchLabel="Search source or evidence ID"
      defaultSort="-collected_at"
      columns={[
        { key: "type", title: "Type", sort: "evidence_type", render: (e) => label(e.evidence_type) },
        { key: "reference", title: "Source reference", render: (e) => <span className="mono">{e.source_reference}</span> },
        { key: "class", title: "Data label", render: (e) => <Tag>{label(e.source_class)}</Tag> },
        { key: "redactions", title: "Redactions", numeric: true, render: (e) => e.redactions },
        { key: "hash", title: "SHA-256", render: (e) => <span className="mono" title={e.content_hash}>{e.content_hash.slice(0, 12)}…</span> },
        { key: "at", title: "Collected", sort: "collected_at", render: (e) => <Time value={e.collected_at} /> },
        { key: "open", title: "Record", render: (e) => <EvidenceLink id={e.id} text="View" /> },
      ]}
      filters={[
        { name: "evidence_type", title: "Type", options: ["http_response", "script_routes", "endpoint_check", "api_specification", "robots_txt", "public_seed_record", "certificate_transparency"] },
        { name: "source_class", title: "Data label", options: ["LOCAL_LAB", "PUBLIC_SOURCE", "SIMULATED"] },
      ]}
      empty="No evidence is stored in this workspace."
    />
  );
}

export function AuditPage() {
  return (
    <ListPage<AuditEvent>
      title="Audit trail"
      intro="Who did what, when and why. The database rejects changes to these rows. Sign-ins and platform controls appear in every workspace."
      resource="audit-events"
      searchLabel="Search action, actor or correlation ID"
      defaultSort="-created_at"
      columns={[
        { key: "at", title: "Time", sort: "created_at", render: (e) => <Time value={e.created_at} /> },
        { key: "actor", title: "Actor", sort: "actor", render: (e) => <><span className="wrap">{e.actor}</span><div className="small muted">{label(e.actor_type)}</div></> },
        { key: "action", title: "Action", sort: "action", render: (e) => <span className="mono">{e.action}</span> },
        { key: "outcome", title: "Outcome", render: (e) => <Status value={e.outcome} /> },
        { key: "summary", title: "Details", render: (e) => <><span className="wrap">{e.summary}</span>{e.reason && <div className="small muted wrap">Reason: {e.reason}</div>}</> },
        { key: "correlation", title: "Correlation ID", render: (e) => <span className="mono">{e.correlation_id}</span> },
      ]}
      filters={[{ name: "outcome", title: "Outcome", options: ["success", "denied", "failure"] }]}
      empty="No audit events are stored."
    />
  );
}
