import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Link } from "react-router";
import { DataTable, ListPage } from "../components/ListPage";
import { Dialog, ErrorNotice, EvidenceLink, Field, Notice, PageHeader, Panel, QueryView, ReasonDialog, Status, Tag, Time } from "../components/ui";
import { type Asset, get, type Page, post } from "../lib/api";
import { label } from "../lib/format";
import type { Feed, Indicator, IndicatorMatch, Service, ThirdParty } from "../lib/intel";
import { useWorkspace } from "../lib/session";

/* --- third parties --- */

const CATEGORIES = ["CDN/WAF", "Cloud provider", "Open-source CDN", "Payment gateway", "CRM", "Analytics", "KYC/identity service", "Customer onboarding SaaS", "External API provider", "Identity provider", "Support", "Uncategorised"];

export function ThirdPartiesPage() {
  const { base, can } = useWorkspace();
  const client = useQueryClient();
  const [review, setReview] = useState<{ party: ThirdParty; identity: string } | null>(null);
  return (
    <>
      <ListPage<ThirdParty>
        title="Third parties"
        intro="Services that assets were seen to use. A technical dependency does not show a contract, and nothing here says that a provider has a problem. Providers are never contacted."
        resource="third-parties"
        searchLabel="Search provider"
        defaultSort="name"
        columns={[
          { key: "name", title: "Provider", sort: "name", render: (t) => <>{t.name}<div className="small muted">{t.category}</div></> },
          { key: "identity", title: "Identity", render: (t) => <Status value={t.identity === "confirmed" ? "attributed" : t.identity === "rejected" ? "rejected" : "inferred"} text={label(t.identity)} /> },
          { key: "confidence", title: "Confidence", render: (t) => t.confidence },
          { key: "assets", title: "Dependent assets", render: (t) => <ul>{t.dependent_assets.map((a) => <li key={a.id}><Link to={`/assets/${a.id}`} className="mono">{a.name}</Link></li>)}</ul> },
          { key: "share", title: "Concentration", numeric: true, render: (t) => `${Math.round(t.share_of_dependent_assets * 100)}%` },
          { key: "services", title: "Business services", render: (t) => t.services.join(", ") || <span className="muted">None mapped</span> },
          { key: "links", title: "Evidence", render: (t) => <ul>{t.links.map((l) => <li key={l.source + l.via + l.kind} className="small wrap prose">{label(l.kind)} <span className="mono">{l.via}</span> <EvidenceLink id={l.evidence_id} text="View" /></li>)}</ul> },
          ...(can("vendor.review") ? [{ key: "act", title: "Review", render: (t: ThirdParty) => <button type="button" className="btn btn-quiet" onClick={() => setReview({ party: t, identity: t.identity === "confirmed" ? "rejected" : "confirmed" })}>Review</button> }] : []),
        ]}
        filters={[{ name: "category", title: "Category", options: CATEGORIES }, { name: "identity", title: "Identity", options: ["inferred", "confirmed", "rejected"] }]}
        empty="No third party has been identified. They come from scripts, resources, DNS aliases and imported records."
      />
      {review && (
        <ReasonDialog
          title={`Review ${review.party.name}`}
          action="Save"
          onClose={() => setReview(null)}
          onSubmit={async (reason) => {
            await post(`${base}/third-parties/${review.party.id}`, { identity: review.identity, reason });
            await client.invalidateQueries({ queryKey: [base] });
          }}
        >
          <Field label="Identity" hint="Confirm only with a source such as a contract or the service owner.">
            {(props) => (
              <select {...props} value={review.identity} onChange={(e) => setReview({ ...review, identity: e.target.value })}>
                {["confirmed", "inferred", "rejected"].map((o) => <option key={o} value={o}>{label(o)}</option>)}
              </select>
            )}
          </Field>
        </ReasonDialog>
      )}
    </>
  );
}

/* --- threat intelligence --- */

export function ThreatsPage() {
  const { base, can } = useWorkspace();
  const client = useQueryClient();
  const [review, setReview] = useState<{ match: IndicatorMatch; status: "confirmed" | "dismissed" } | null>(null);
  return (
    <>
      <ListPage<Indicator>
        title="Threat intelligence"
        intro="Indicators from files you import, compared with stored assets. A match shows shared data. It does not identify an attacker or prove an incident. Values are written so that they cannot be opened by accident."
        resource="indicators"
        searchLabel="Search value or source"
        defaultSort="-last_seen_at"
        actions={can("data.import") && <Link to="/import" className="btn">Import indicators</Link>}
        columns={[
          { key: "value", title: "Indicator", sort: "value", render: (i) => <><span className="mono">{i.value}</span><div className="small muted">{label(i.type)}</div></> },
          { key: "category", title: "Category", sort: "category", render: (i) => <>{label(i.category)}<div className="small muted">{label(i.claim_status)}</div></> },
          { key: "source", title: "Source", render: (i) => <><span className="wrap">{i.source}</span><div className="small muted wrap">{i.reference}</div></> },
          { key: "label", title: "Data label", render: (i) => <><Tag>{label(i.source_class)}</Tag> <Tag>{i.handling}</Tag></> },
          { key: "confidence", title: "Confidence", render: (i) => i.confidence },
          { key: "expires", title: "Expires", sort: "expires_at", render: (i) => (i.expired ? <Status value="stale" text="Expired" /> : <Time value={i.expires_at} />) },
          {
            key: "matches",
            title: "Matches",
            render: (i) =>
              i.matches.length ? (
                <ul className="stack-s">
                  {i.matches.map((m) => (
                    <li key={m.id}>
                      <Link to={`/assets/${m.asset_id}`} className="mono">{m.asset}</Link>
                      <div className="small wrap">{m.explanation}. {m.confidence} confidence.</div>
                      {m.status !== "new" ? (
                        <div className="small muted">{label(m.status)}: {m.reason}</div>
                      ) : can("finding.review") ? (
                        <span className="row">
                          <button type="button" className="btn btn-quiet" onClick={() => setReview({ match: m, status: "confirmed" })}>Confirm</button>
                          <button type="button" className="btn btn-quiet" onClick={() => setReview({ match: m, status: "dismissed" })}>Dismiss</button>
                        </span>
                      ) : null}
                    </li>
                  ))}
                </ul>
              ) : (
                <span className="muted">None</span>
              ),
          },
        ]}
        filters={[
          { name: "matched", title: "Matched", options: ["true"] },
          { name: "validity", title: "Validity", options: ["active", "expired"] },
          { name: "category", title: "Category", options: ["phishing", "malicious_domain", "malicious_ip", "malware_infrastructure", "extortion_claim", "credential_exposure_alert", "vendor_incident"] },
          { name: "indicator_type", title: "Type", options: ["domain", "ip", "url", "certificate"] },
        ]}
        empty="No indicators have been imported. This is not a statement that there are no threats."
      />
      {review && (
        <ReasonDialog
          title={`${review.status === "confirmed" ? "Confirm" : "Dismiss"} this match?`}
          action={review.status === "confirmed" ? "Confirm match" : "Dismiss match"}
          onClose={() => setReview(null)}
          onSubmit={async (reason) => {
            await post(`${base}/indicator-matches/${review.match.id}`, { status: review.status, reason });
            await client.invalidateQueries({ queryKey: [base] });
          }}
        >
          <p>{review.match.explanation}</p>
        </ReasonDialog>
      )}
    </>
  );
}

/* --- business services --- */

export function ServicesPage() {
  const { base, can } = useWorkspace();
  const client = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [mapping, setMapping] = useState<Service | null>(null);
  const [removing, setRemoving] = useState<{ service: Service; asset: { id: string; name: string } } | null>(null);
  const services = useQuery({ queryKey: [base, "services"], queryFn: ({ signal }) => get<Service[]>(`${base}/services`, signal) });
  const manage = can("service.manage");
  const refresh = () => client.invalidateQueries({ queryKey: [base] });
  return (
    <div className="page">
      <PageHeader title="Business services" actions={manage && <button type="button" className="btn btn-primary" onClick={() => setCreating(true)}>New service</button>}>
        What the bank needs to keep running, and the assets that support it. Exposure paths end here, and criticality feeds the risk estimate.
      </PageHeader>
      <QueryView query={services} what="services">
        {(rows) =>
          rows.length ? (
            rows.map((service) => (
              <Panel key={service.id} title={service.name} flush actions={manage && <button type="button" className="btn" onClick={() => setMapping(service)}>Map an asset</button>}>
                <p className="panel-note">{service.criticality} criticality · {service.data_sensitivity} data sensitivity · {service.availability} availability need{service.owner && ` · ${service.owner}`}</p>
                {service.assets.length ? (
                  <DataTable
                    caption={`Assets of ${service.name}`}
                    rows={service.assets}
                    columns={[
                      { key: "name", title: "Asset", render: (a) => <Link to={`/assets/${a.id}`} className="mono">{a.name}</Link> },
                      { key: "reason", title: "Why", render: (a) => <span className="wrap">{a.reason}</span> },
                      { key: "by", title: "Mapped by", render: (a) => a.mapped_by },
                      ...(manage ? [{ key: "act", title: "Change", render: (a: { id: string; name: string }) => <button type="button" className="btn btn-quiet" onClick={() => setRemoving({ service, asset: a })}>Remove</button> }] : []),
                    ]}
                  />
                ) : (
                  <p className="empty">No asset is mapped, so no path can reach this service in the model.</p>
                )}
              </Panel>
            ))
          ) : (
            <div className="panel"><p className="empty">No business service is defined. Without one, the graph cannot show which exposures matter most.</p></div>
          )
        }
      </QueryView>
      {creating && <ServiceDialog onClose={() => setCreating(false)} onSaved={refresh} />}
      {mapping && <MapDialog service={mapping} onClose={() => setMapping(null)} onSaved={refresh} />}
      {removing && (
        <ReasonDialog title={`Remove ${removing.asset.name}?`} action="Remove mapping" onClose={() => setRemoving(null)} onSubmit={async (reason) => {
          await post(`${base}/services/${removing.service.id}/mapping`, { asset_id: removing.asset.id, reason, mapped: false });
          await refresh();
        }}><p>The asset stays in the inventory. Only its link to {removing.service.name} is removed.</p></ReasonDialog>
      )}
    </div>
  );
}

function ServiceDialog({ onClose, onSaved }: { onClose: () => void; onSaved: () => Promise<void> }) {
  const { base } = useWorkspace();
  const [form, setForm] = useState({ name: "", criticality: "High", data_sensitivity: "Medium", availability: "Medium", owner: "" });
  const save = useMutation({ mutationFn: () => post(`${base}/services`, form), onSuccess: async () => { await onSaved(); onClose(); } });
  const choose = (name: "criticality" | "data_sensitivity" | "availability", text: string, options: string[]) => (
    <Field label={text}>{(props) => <select {...props} value={form[name]} onChange={(e) => setForm({ ...form, [name]: e.target.value })}>{options.map((o) => <option key={o}>{o}</option>)}</select>}</Field>
  );
  return (
    <Dialog title="New business service" onClose={onClose} dirty={form.name.length > 0}>
      <form onSubmit={(e) => { e.preventDefault(); if (!save.isPending) save.mutate(); }}>
        <div className="body stack">
          <Field label="Name">{(props) => <input {...props} required minLength={3} maxLength={200} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
          <div className="form-grid">
            {choose("criticality", "Criticality", ["Critical", "High", "Medium", "Low"])}
            {choose("data_sensitivity", "Data sensitivity", ["High", "Medium", "Low"])}
            {choose("availability", "Availability need", ["High", "Medium", "Low"])}
            <Field label="Owner (optional)">{(props) => <input {...props} maxLength={200} value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} />}</Field>
          </div>
          {save.error && <ErrorNotice error={save.error} />}
        </div>
        <footer><button type="button" className="btn" onClick={onClose}>Cancel</button><button type="submit" className="btn btn-primary" disabled={save.isPending}>Create service</button></footer>
      </form>
    </Dialog>
  );
}

function MapDialog({ service, onClose, onSaved }: { service: Service; onClose: () => void; onSaved: () => Promise<void> }) {
  const { base } = useWorkspace();
  const [asset, setAsset] = useState("");
  const assets = useQuery({ queryKey: [base, "all-assets"], queryFn: () => get<Page<Asset>>(`${base}/assets?sort=display_name&page_size=200`) });
  const taken = new Set(service.assets.map((a) => a.id));
  return (
    <ReasonDialog title={`Map an asset to ${service.name}`} action="Map asset" onClose={onClose} onSubmit={async (reason) => {
      if (!asset) throw new Error("Choose an asset first.");
      await post(`${base}/services/${service.id}/mapping`, { asset_id: asset, reason });
      await onSaved();
    }}>
      <Field label="Asset">
        {(props) => (
          <select {...props} required value={asset} onChange={(e) => setAsset(e.target.value)}>
            <option value="">{assets.isPending ? "Loading…" : "Choose an asset"}</option>
            {assets.data?.items.filter((a) => !taken.has(a.id)).map((a) => <option key={a.id} value={a.id}>{a.display_name} ({label(a.asset_type)})</option>)}
          </select>
        )}
      </Field>
    </ReasonDialog>
  );
}

/* --- feeds --- */

const FEED_NAMES: Record<string, string> = { nvd: "NVD vulnerability records", kev: "CISA known exploited", epss: "FIRST EPSS scores", debian: "Debian security tracker" };

export function FeedsPage() {
  const { can } = useWorkspace();
  const client = useQueryClient();
  const picker = useRef<HTMLInputElement>(null);
  const [name, setName] = useState("nvd");
  const feeds = useQuery({ queryKey: ["feeds"], queryFn: ({ signal }) => get<Feed[]>("/feeds", signal) });
  const upload = useMutation({
    mutationFn: async () => {
      const file = picker.current?.files?.[0];
      if (!file) throw new Error("Choose a file first.");
      return post<{ records: number; rejected: number }>(`/feeds/${name}`, await file.text());
    },
    onSettled: () => client.invalidateQueries(),
  });
  return (
    <div className="page">
      <PageHeader title="Intelligence sources">Public records used to assess findings. Publication time and import time are shown separately, and a failed import keeps the older data.</PageHeader>
      <QueryView query={feeds} what="sources">
        {(rows) => (
          <div className="panel">
            <DataTable
              caption="Intelligence sources"
              rows={rows}
              columns={[
                { key: "name", title: "Source", render: (f) => FEED_NAMES[f.id] ?? f.id },
                { key: "status", title: "State", render: (f) => <><Status value={f.status} />{f.error && <div className="small wrap">{f.error}</div>}</> },
                { key: "records", title: "Records", numeric: true, render: (f) => f.record_count.toLocaleString("en-IN") },
                { key: "rejected", title: "Rejected", numeric: true, render: (f) => f.rejected_count },
                { key: "published", title: "Published", render: (f) => <Time value={f.published_at} /> },
                { key: "imported", title: "Last import", render: (f) => <Time value={f.last_success_at} /> },
                { key: "source", title: "Origin and terms", render: (f) => <><span className="small wrap">{f.source || "Not imported"}</span><div className="small muted wrap">{f.terms}</div></> },
              ]}
            />
          </div>
        )}
      </QueryView>
      <div className="cols cols-even">
        {can("feed.manage") && (
          <Panel title="Import a downloaded file">
            <form className="stack" onSubmit={(e) => { e.preventDefault(); if (!upload.isPending) upload.mutate(); }}>
              <Field label="Source">{(props) => <select {...props} value={name} onChange={(e) => setName(e.target.value)}>{Object.entries(FEED_NAMES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>}</Field>
              <Field label="File, up to 2 MB" hint="Larger files are imported on the server.">{(props) => <input {...props} ref={picker} type="file" required accept=".json,.csv" />}</Field>
              <div><button type="submit" className="btn btn-primary" disabled={upload.isPending}>{upload.isPending ? "Importing…" : "Import"}</button></div>
              {upload.error && <ErrorNotice error={upload.error} />}
              {upload.data && <Notice tone="good" role="status">{upload.data.records} records imported, {upload.data.rejected} rejected.</Notice>}
            </form>
          </Panel>
        )}
        <Panel title="Download current data">
          <div className="stack-s">
            <p>An administrator runs this on the server. It contacts only the four official sources, and asks NVD only about products in the inventory.</p>
            <pre className="evidence" tabIndex={0}>python -m app.manage feeds-sync</pre>
          </div>
        </Panel>
      </div>
    </div>
  );
}
