import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { ListPage } from "../components/ListPage";
import { Dialog, ErrorNotice, EvidenceLink, Facts, Field, Notice, PageHeader, Panel, QueryView, Severity, Status, Tag, Time } from "../components/ui";
import { get, post } from "../lib/api";
import { formatDate, label } from "../lib/format";
import type { Finding, FindingDetail, Remark, RemarkContent } from "../lib/intel";
import { useWorkspace } from "../lib/session";

const REVIEW = ["new", "needs_validation", "confirmed", "false_positive", "accepted_risk", "remediation_planned", "remediation_in_progress", "resolved", "reopened"];
const APPLICABILITY = ["applicable_evidence_supported", "likely_applicable", "needs_verification", "not_applicable", "rejected_false_positive"];
const QUEUES: [string, string][] = [
  ["", "Risk queue"],
  ["validation_priority=true", "Validate first"],
  ["kev=true", "Known exploited"],
  ["assignee=unassigned", "Unassigned"],
  ["state=closed", "Closed and ruled out"],
];

export function FindingsPage() {
  const { can } = useWorkspace();
  const [params] = useSearchParams();
  const [bulk, setBulk] = useState<string[] | null>(null);
  const current = QUEUES.slice(1).find(([query]) => {
    const [key, value] = query.split("=");
    return params.get(key!) === value;
  });
  return (
    <>
      <ListPage<Finding>
        title="Findings"
        intro="Ordered by risk. A finding is a match between what was seen and public records. Nothing here was exploited or tested for exploitation."
        resource="findings"
        searchLabel="Search CVE, product or asset"
        defaultSort="-risk_score"
        exportable
        notice={
          <nav className="tabs" aria-label="Finding queues">
            {QUEUES.map(([query, name]) => (
              <Link key={name} to={query ? `?${query}` : "?"} aria-current={(current?.[1] ?? "Risk queue") === name ? "page" : undefined}>
                {name}
              </Link>
            ))}
          </nav>
        }
        selection={can("finding.review") ? { label: "Change status", onAction: setBulk } : undefined}
        columns={[
          { key: "risk", title: "Risk", sort: "risk_score", render: (f) => <><Severity value={f.risk_override || f.risk_band} />{f.risk_score !== null && <div className="small muted num-left">{f.risk_score} of 100</div>}</> },
          { key: "key", title: "Finding", sort: "key", render: (f) => <><Link to={`/findings/${f.id}`} className="mono nowrap">{f.key}</Link><div className="small muted wrap clamp">{f.title}</div></> },
          { key: "asset", title: "Asset", render: (f) => <Link to={`/assets/${f.asset_id}`} className="mono">{f.asset_name}</Link> },
          { key: "product", title: "Product", render: (f) => (f.product ? <>{f.product}<div className="small mono">{f.detected_version}</div></> : <span className="muted">Configuration</span>) },
          { key: "cvss", title: "CVSS", numeric: true, render: (f) => f.cvss_score ?? <span className="muted">None</span> },
          { key: "epss", title: "EPSS", numeric: true, render: (f) => (f.epss === null ? <span className="muted">None</span> : `${(f.epss * 100).toFixed(1)}%`) },
          { key: "kev", title: "KEV", render: (f) => (f.kev ? "Listed" : <span className="muted">No</span>) },
          { key: "applicability", title: "Applies?", sort: "applicability", render: (f) => <><Status value={f.applicability} /><div className="small muted">{f.confidence} confidence</div></> },
          { key: "review", title: "Review", sort: "review_status", render: (f) => <>{label(f.review_status)}<div className="small muted">{f.assignee || "Unassigned"}{f.due_date && `, due ${f.due_date}`}</div></> },
        ]}
        filters={[
          { name: "risk_band", title: "Risk", options: ["Critical", "High", "Medium", "Low", "Informational"] },
          { name: "applicability", title: "Applies?", options: APPLICABILITY },
          { name: "review_status", title: "Review", options: REVIEW },
          { name: "finding_type", title: "Type", options: ["vulnerability", "configuration"] },
        ]}
        empty={<>No open findings. That means nothing matched the stored evidence, not that the assets are free of flaws. <Link to="/feeds">Check that the vulnerability data is current</Link></>}
      />
      {bulk && <ReviewFinding ids={bulk} from={null} onClose={() => setBulk(null)} />}
    </>
  );
}

const NEXT: Record<string, string[]> = {
  new: ["needs_validation", "confirmed", "false_positive", "accepted_risk", "remediation_planned"],
  needs_validation: ["confirmed", "false_positive", "accepted_risk", "remediation_planned"],
  confirmed: ["remediation_planned", "accepted_risk", "false_positive", "needs_validation"],
  remediation_planned: ["remediation_in_progress", "confirmed", "accepted_risk"],
  remediation_in_progress: ["resolved", "confirmed"],
  resolved: ["reopened"],
  false_positive: ["reopened"],
  accepted_risk: ["reopened"],
  reopened: ["needs_validation", "confirmed", "false_positive", "accepted_risk", "remediation_planned"],
};

function ReviewFinding({ ids, from, onClose }: { ids: string[]; from: FindingDetail | null; onClose: () => void }) {
  const { base } = useWorkspace();
  const client = useQueryClient();
  const steps = from ? (NEXT[from.review_status] ?? []) : NEXT.new!;
  const [field, setField] = useState("review_status");
  const [value, setValue] = useState(steps[0] ?? "");
  const [reason, setReason] = useState("");
  const save = useMutation({
    mutationFn: () => (from ? post(`${base}/findings/${from.id}`, { [field]: value, reason }) : post(`${base}/findings/bulk`, { ids, [field]: value, reason })),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: [base] });
      onClose();
    },
  });
  const fields: [string, string][] = [["review_status", "Status"], ["assignee", "Assignee"], ["due_date", "Due date"], ["ticket", "Ticket reference"], ["risk_override", "Risk band override"]];
  return (
    <Dialog title={from ? `Update ${from.key}` : `Update ${ids.length} findings`} onClose={onClose} dirty={reason.length > 0}>
      <form onSubmit={(event) => { event.preventDefault(); if (!save.isPending) save.mutate(); }}>
        <div className="body stack">
          <div className="form-grid">
            <Field label="Change">
              {(props) => (
                <select {...props} value={field} onChange={(e) => { setField(e.target.value); setValue(e.target.value === "review_status" ? (steps[0] ?? "") : e.target.value === "risk_override" ? "High" : ""); }}>
                  {fields.map(([key, name]) => <option key={key} value={key}>{name}</option>)}
                </select>
              )}
            </Field>
            <Field label="New value" hint={field === "assignee" ? "A username. Leave empty to unassign." : undefined}>
              {(props) =>
                field === "review_status" || field === "risk_override" ? (
                  <select {...props} value={value} onChange={(e) => setValue(e.target.value)}>
                    {(field === "review_status" ? steps : ["Critical", "High", "Medium", "Low", "Informational", ""]).map((o) => <option key={o} value={o}>{o ? label(o) : "Use the calculated band"}</option>)}
                  </select>
                ) : (
                  <input {...props} type={field === "due_date" ? "date" : "text"} required={field === "due_date"} maxLength={200} value={value} onChange={(e) => setValue(e.target.value)} />
                )
              }
            </Field>
          </div>
          {!from && <p className="small">Either every selected finding changes, or none does.</p>}
          {value === "accepted_risk" && <Notice tone="warning">Accepting a risk removes it from the queue. New evidence reopens it.</Notice>}
          <Field label="Reason" hint="Recorded in the finding history and the audit trail.">
            {(props) => <textarea {...props} required minLength={3} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />}
          </Field>
          {save.error && <ErrorNotice error={save.error} />}
        </div>
        <footer>
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={save.isPending}>{save.isPending ? "Saving…" : "Save"}</button>
        </footer>
      </form>
    </Dialog>
  );
}

const List = ({ title, items, none }: { title: string; items?: string[]; none: string }) => (
  <div>
    <h3>{title}</h3>
    {items?.length ? <ul className="bullets">{items.map((item) => <li key={item} className="wrap">{item}</li>)}</ul> : <p className="muted">{none}</p>}
  </div>
);

export function FindingPage() {
  const { base, can } = useWorkspace();
  const { id = "" } = useParams();
  const [reviewing, setReviewing] = useState(false);
  const finding = useQuery({ queryKey: [base, "finding", id], queryFn: ({ signal }) => get<FindingDetail>(`${base}/findings/${id}`, signal) });
  const f = finding.data;
  return (
    <div className="page">
      <PageHeader title={f?.key ?? "Finding"} crumbs={[["Findings", "/findings"]]} actions={f && can("finding.review") && <button type="button" className="btn btn-primary" onClick={() => setReviewing(true)}>Update finding</button>}>
        {f && <span className="wrap">{f.vulnerability ? `${f.product} ${f.detected_version} on ${f.asset_name}` : f.title}</span>}
      </PageHeader>
      <QueryView query={finding} what="the finding">
        {(item) => (
          <>
            {!item.current && <Notice tone="info">The latest evidence no longer shows this. It is kept for history.</Notice>}
            <div className="panel"><div className="body">
              <Facts items={[
                ["Risk", <><Severity value={item.risk_override || item.risk_band} />{item.risk_override && <div className="small muted">Set by an analyst; calculated {item.risk_band}</div>}</>],
                ["Does it apply?", <><Status value={item.applicability} /><div className="small muted">{item.confidence} confidence</div></>],
                ["Exploitability", "Not tested"],
                ["Asset", <Link to={`/assets/${item.asset_id}`} className="mono">{item.asset_name}</Link>],
                ["Detected", item.product ? <>{item.product} <span className="mono">{item.detected_version}</span></> : "Configuration"],
                ["Review", label(item.review_status)],
                ["Assignee", item.assignee || "Unassigned"],
                ["Due", item.due_date || "Not set"],
                ["Ticket", item.ticket || "None"],
                ["Last seen", <Time value={item.last_seen_at} />],
              ]} />
            </div></div>
            <div className="cols">
              <div className="stack">
                <Panel title="Why this assessment" actions={<EvidenceLink id={item.evidence_id} />}>
                  <div className="stack">
                    <p>{item.assessment.reason}</p>
                    <List title="Supports" items={item.assessment.supporting} none="Nothing" />
                    <List title="Speaks against" items={item.assessment.contradicting} none="Nothing" />
                    <List title="Still unknown" items={item.assessment.missing} none="Nothing listed" />
                    <div><h3>Decision steps</h3><ol className="steps">{item.assessment.steps?.map((step) => <li key={step.agent}><strong>{step.agent}</strong> {step.outcome.endsWith(" (upheld)") ? "agrees" : label(step.outcome)}</li>)}</ol></div>
                    <div><h3>Recommended next step</h3><p className="wrap">{item.recommendation}</p></div>
                  </div>
                </Panel>
                <RiskPanel finding={item} />
                <Remarks finding={item} />
                <Panel title="History">
                  <ol className="timeline wide">
                    {item.events.map((event) => (
                      <li key={event.id}>
                        <time dateTime={event.at}>{formatDate(event.at)}</time>
                        <span className="wrap">{event.actor}</span>
                        <span className="wrap">{label(event.kind)}{event.after && `: ${event.before ? `${label(event.before)} to ` : ""}${label(event.after)}`}{event.comment && <div className="small muted">{event.comment}</div>}</span>
                      </li>
                    ))}
                  </ol>
                </Panel>
              </div>
              {item.vulnerability ? (
                <Panel title="Public record">
                  <div className="stack">
                    {item.vulnerability.feed_stale && <Notice tone="warning">This data is stale. Last import: {formatDate(item.vulnerability.feed_synced_at)}</Notice>}
                    <p className="wrap">{item.vulnerability.description}</p>
                    <Facts items={[
                      ["CVSS", item.cvss_score === null ? "Not scored" : `${item.cvss_score} (v${item.vulnerability.cvss_version})`],
                      ["EPSS", item.epss === null ? "Not available" : `${(item.epss * 100).toFixed(1)}%, ${item.vulnerability.epss_date}`],
                      ["CISA KEV", item.kev ? `Listed ${item.vulnerability.kev_added}` : "Not listed"],
                      ["Record status", item.vulnerability.status],
                      ["Published", <Time value={item.vulnerability.published_at} />],
                      ["Modified", <Time value={item.vulnerability.modified_at} />],
                    ]} />
                    {item.vulnerability.cvss_vector && <p className="mono">{item.vulnerability.cvss_vector}</p>}
                    <p className="small muted">CVSS rates severity. EPSS estimates use across the internet in the next 30 days. Neither describes this asset.</p>
                    {item.vulnerability.distribution_fixes.length > 0 && (
                      <div><h3>Distribution fixes</h3><ul className="bullets">{item.vulnerability.distribution_fixes.map((fix) => <li key={fix.release + fix.package}>{label(fix.release)}: {fix.package} <span className="mono">{fix.fixed || fix.status}</span></li>)}</ul></div>
                    )}
                    <div><h3>References</h3><ul className="stack-s">{item.vulnerability.references.filter((url) => /^https?:/.test(url)).map((url) => <li key={url} className="small"><a href={url} target="_blank" rel="noreferrer noopener" className="wrap">{url}</a></li>)}</ul></div>
                  </div>
                </Panel>
              ) : (
                <Panel title="Rule"><p>This comes from a configuration rule, not from a CVE record. It describes one observation and may have an explanation that is not visible from outside.</p></Panel>
              )}
            </div>
            {reviewing && <ReviewFinding ids={[item.id]} from={item} onClose={() => setReviewing(false)} />}
          </>
        )}
      </QueryView>
    </div>
  );
}

function RiskPanel({ finding }: { finding: FindingDetail }) {
  const { contributions, weights, factors, missing, score, formula_version } = finding.risk_detail;
  if (!contributions) return <Panel title="Risk estimate"><p className="muted">Not scored, because the finding is not open.</p></Panel>;
  return (
    <Panel title={`Risk estimate: ${score} of 100`}>
      <table className="plain">
        <thead><tr><th scope="col">Factor</th><th scope="col" className="num">Input</th><th scope="col" className="num">Weight</th><th scope="col" className="num">Points</th></tr></thead>
        <tbody>
          {Object.entries(contributions).map(([name, points]) => (
            <tr key={name}><td>{label(name)}</td><td className="num">{factors?.[name]?.toFixed(2)}</td><td className="num">{weights?.[name]}</td><td className="num">{points.toFixed(1)}</td></tr>
          ))}
        </tbody>
      </table>
      {missing && missing.length > 0 && <div style={{ marginTop: 12 }}><List title="Assumed because it is missing" items={missing} none="" /></div>}
      <p className="small muted" style={{ marginTop: 12 }}>Formula {formula_version}. The weights are project assumptions. Confidence is shown separately and does not lower the score.</p>
    </Panel>
  );
}

function Remarks({ finding }: { finding: FindingDetail }) {
  const { base, can } = useWorkspace();
  const client = useQueryClient();
  const refresh = () => client.invalidateQueries({ queryKey: [base, "finding", finding.id] });
  const draft = useMutation({ mutationFn: () => post(`${base}/findings/${finding.id}/remarks`), onSuccess: refresh });
  return (
    <Panel title="Remarks" actions={can("finding.review") && <button type="button" className="btn" disabled={draft.isPending} onClick={() => draft.mutate()}>{draft.isPending ? "Drafting, up to a minute…" : "Draft a remark"}</button>}>
      <div className="stack">
        {draft.error && <ErrorNotice error={draft.error} />}
        {finding.remarks.length ? finding.remarks.map((remark) => <RemarkCard key={remark.id} remark={remark} onDone={refresh} />) : <p className="muted">No remark yet. A draft explains the assessment in plain words and changes nothing until an analyst approves it.</p>}
      </div>
    </Panel>
  );
}

function RemarkCard({ remark, onDone }: { remark: Remark; onDone: () => Promise<void> }) {
  const { base, can } = useWorkspace();
  const [edit, setEdit] = useState<RemarkContent | null>(null);
  const review = useMutation({
    mutationFn: (decision: string) => post(`${base}/remarks/${remark.id}`, { decision, ...(edit && decision === "approved" ? { content: edit } : {}) }),
    onSuccess: async () => { setEdit(null); await onDone(); },
  });
  const { content } = remark;
  const draft = remark.status === "draft";
  return (
    <article className="remark stack-s">
      <p className="row small">
        <Tag>{remark.source === "model" ? `AI draft, ${remark.model}` : "Template"}</Tag>
        <Status value={draft ? "candidate" : remark.status === "approved" ? "good" : "cancelled"} text={draft ? "Needs analyst review" : `${label(remark.status)} by ${remark.reviewer}`} />
        <Time value={remark.at} />
      </p>
      {remark.fallback_reason && <p className="small muted">{remark.fallback_reason}. A fixed template was used.</p>}
      <p className="wrap">{content.observed}</p>
      {edit ? (
        <>
          <Field label="Why it matters">{(props) => <textarea {...props} maxLength={500} value={edit.why_it_matters} onChange={(e) => setEdit({ ...edit, why_it_matters: e.target.value })} />}</Field>
          <Field label="Next step">{(props) => <textarea {...props} maxLength={400} value={edit.next_step} onChange={(e) => setEdit({ ...edit, next_step: e.target.value })} />}</Field>
        </>
      ) : (
        <><p className="wrap">{content.why_it_matters}</p><p className="wrap"><strong>Next step.</strong> {content.next_step}</p></>
      )}
      {content.unknowns.length > 0 && <p className="wrap"><strong>Unknown.</strong> {content.unknowns.join("; ")}</p>}
      {review.error && <ErrorNotice error={review.error} />}
      {draft && can("finding.review") && (
        <div className="row">
          <button type="button" className="btn btn-primary" disabled={review.isPending} onClick={() => review.mutate("approved")}>Approve{edit && " edited text"}</button>
          <button type="button" className="btn" onClick={() => setEdit(edit ? null : content)}>{edit ? "Discard edits" : "Edit"}</button>
          <button type="button" className="btn" disabled={review.isPending} onClick={() => review.mutate("rejected")}>Reject</button>
        </div>
      )}
    </article>
  );
}
