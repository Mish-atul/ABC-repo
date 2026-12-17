import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router";
import { DataTable } from "../components/ListPage";
import { Dialog, ErrorNotice, Facts, Field, Notice, PageHeader, Panel, QueryView, ReasonDialog, Severity, Status, Tag, Time } from "../components/ui";
import { get, type Page, post, type Scope } from "../lib/api";
import { formatDate, label } from "../lib/format";
import type { ChokePoints, Finding, GraphView, Notification, Remediation, Report, Schedule, Simulation } from "../lib/intel";
import { useWorkspace } from "../lib/session";

const percent = (value: number) => `${Math.round(value * 100)}%`;

/* --- choke points and what-if --- */

const ACTIONS: Record<string, string> = {
  patch: "Fix its findings",
  isolate: "Remove the asset from every path",
  restrict: "Close public access",
  add_control: "Add a WAF or MFA control (halves entry weight)",
  remove_dependency: "Stop using a third party",
};

export function ChokePointsPage() {
  const { base, can } = useWorkspace();
  const [simulating, setSimulating] = useState<string | null>(null);
  const points = useQuery({ queryKey: [base, "choke-points"], queryFn: ({ signal }) => get<ChokePoints>(`${base}/choke-points`, signal) });
  const runs = useQuery({ queryKey: [base, "simulations"], queryFn: ({ signal }) => get<Simulation[]>(`${base}/simulations`, signal) });
  return (
    <div className="page">
      <PageHeader title="ChokePoint analysis" actions={can("simulate") && Boolean(points.data?.path_count) && <button type="button" className="btn btn-primary" onClick={() => setSimulating("")}>Run a what-if</button>}>
        Where one fix removes the most modelled paths from an open finding to a business service. This ranks work. It is not proof that a path can be attacked.
      </PageHeader>
      <QueryView query={points} what="the analysis">
        {(data) => (
          <>
            {data.gaps.length > 0 && <Notice tone="warning">{data.gaps.map((gap) => <p key={gap}>{gap}</p>)}<p><Link to="/services">Review business services</Link></p></Notice>}
            {data.truncated && <Notice tone="warning">There are more paths than the model lists, so these shares are partial.</Notice>}
            {data.candidates.length > 0 && (
              <div className="cols">
                <Panel title={`Candidates across ${data.path_count} modelled paths`} flush>
                  <DataTable
                    caption="Choke point candidates"
                    rows={data.candidates}
                    columns={[
                      { key: "label", title: "Asset", render: (c) => <><Link to={c.link} className="mono">{c.label}</Link><div className="small muted">{label(c.type)}</div></> },
                      { key: "share", title: "Share of path weight", render: (c) => <span className="meter"><span className="bar" style={{ width: percent(c.weight_share) }} aria-hidden="true" /><span>{percent(c.weight_share)}</span></span> },
                      { key: "paths", title: "Paths", numeric: true, render: (c) => <>{c.paths}{c.inferred_share > 0 && <div className="small muted">{percent(c.inferred_share)} inferred</div>}</> },
                      { key: "services", title: "Services reached", render: (c) => c.services.join(", ") },
                      ...(can("simulate") ? [{ key: "act", title: "Try", render: (c: ChokePoints["candidates"][number]) => <button type="button" className="btn btn-quiet" onClick={() => setSimulating(c.id)}>What if?</button> }] : []),
                    ]}
                  />
                </Panel>
                <div className="stack">
                  <Panel title="Best order for three fixes">
                    <ol className="bullets numbered">{data.fix_order.map((step) => <li key={step.id}><span className="mono">{step.label}</span><div className="small muted">{step.paths_left} {step.paths_left === 1 ? "path" : "paths"} and {percent(step.weight_left_share)} of the weight remain</div></li>)}</ol>
                  </Panel>
                  <Panel title="Smallest set that cuts every path"><ul className="bullets">{data.minimum_cut.map((name) => <li key={name} className="mono">{name}</li>)}</ul></Panel>
                </div>
              </div>
            )}
            <Panel title="What the model assumes">
              <ul className="bullets">{data.assumptions.map((text) => <li key={text}>{text}</li>)}</ul>
              <p className="small muted" style={{ marginTop: 12 }}>Model {data.model_version}, graph of {formatDate(data.created_at)}, snapshot <span className="mono">{data.snapshot_id.slice(0, 8)}</span></p>
            </Panel>
          </>
        )}
      </QueryView>
      <Panel title="Earlier simulations" flush>
        <QueryView query={runs} what="simulations">
          {(rows) => rows.length ? (
            <DataTable
              caption="Earlier simulations"
              rows={rows}
              columns={[
                { key: "name", title: "Simulation", render: (s) => <>{s.name}<div className="small muted">{s.created_by}, <Time value={s.created_at} /></div></> },
                { key: "actions", title: "Hypothetical changes", render: (s) => <ul>{s.actions.map((a) => <li key={a.kind + a.target} className="wrap">{label(a.kind)}: <span className="mono">{a.label}</span></li>)}</ul> },
                { key: "paths", title: "Paths", render: (s) => `${s.before.paths} to ${s.after.paths}` },
                { key: "weight", title: "Path weight", render: (s) => `${s.before.weight.toFixed(1)} to ${s.after.weight.toFixed(1)}` },
                { key: "left", title: "Still reached", render: (s) => s.after.services_reached.join(", ") || "None" },
                { key: "fix", title: "Follow up", render: (s) => (can("finding.review") ? <Link to={`/remediations?simulation=${s.id}`}>Propose as a fix</Link> : "None") },
              ]}
            />
          ) : <p className="empty">No simulation has been run.</p>}
        </QueryView>
      </Panel>
      {simulating !== null && <SimulateDialog initial={simulating} onClose={() => setSimulating(null)} />}
    </div>
  );
}

function SimulateDialog({ initial, onClose }: { initial: string; onClose: () => void }) {
  const { base } = useWorkspace();
  const client = useQueryClient();
  const view = useQuery({ queryKey: [base, "graph", ""], queryFn: () => get<GraphView>(`${base}/graph`) });
  const [name, setName] = useState("");
  const [actions, setActions] = useState([{ kind: "patch", target: initial }]);
  const run = useMutation({
    mutationFn: () => post<Simulation>(`${base}/simulations`, { name, snapshot_id: view.data!.snapshot_id, actions }),
    onSuccess: () => client.invalidateQueries({ queryKey: [base, "simulations"] }),
  });
  const choices = (kind: string) =>
    (view.data?.graph.nodes ?? []).filter((n) => (kind === "remove_dependency" ? n.type === "third_party" : kind === "patch" ? ["web_application", "domain", "subdomain", "finding"].includes(n.type) : ["web_application", "domain", "subdomain", "internal_service"].includes(n.type)));
  const change = (index: number, part: Partial<{ kind: string; target: string }>) => setActions(actions.map((a, i) => (i === index ? { ...a, ...part } : a)));
  const result = run.data;
  return (
    <Dialog title="What if?" onClose={onClose} dirty={!result && name.length > 0}>
      <form onSubmit={(e) => { e.preventDefault(); if (!run.isPending) run.mutate(); }}>
        <div className="body stack">
          <Notice tone="info"><strong>SIMULATION ONLY. No system is changed</strong> and nothing is contacted.</Notice>
          {result ? (
            <>
              <table className="plain"><thead><tr><th scope="col">Measure</th><th scope="col" className="num">Before</th><th scope="col" className="num">After</th></tr></thead>
                <tbody>
                  <tr><td>Modelled paths</td><td className="num">{result.before.paths}</td><td className="num">{result.after.paths}</td></tr>
                  <tr><td>Path weight</td><td className="num">{result.before.weight.toFixed(2)}</td><td className="num">{result.after.weight.toFixed(2)}</td></tr>
                  <tr><td>Open findings in the model</td><td className="num">{result.before.open_findings}</td><td className="num">{result.after.open_findings}</td></tr>
                  <tr><td>Services reached</td><td>{result.before.services_reached.join(", ")}</td><td>{result.after.services_reached.join(", ") || "None"}</td></tr>
                </tbody></table>
              <div><h3>Paths that remain</h3>{result.after.top_paths.length ? <ul className="bullets small">{result.after.top_paths.map((p) => <li key={p.labels.join()} className="wrap">{p.labels.join(" → ")}</li>)}</ul> : <p>No modelled path remains. Unrecorded dependencies may still exist.</p>}</div>
            </>
          ) : (
            <>
              <Field label="Name">{(props) => <input {...props} required minLength={3} maxLength={200} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
              {actions.map((action, index) => (
                <div className="form-grid" key={index}>
                  <Field label={`Change ${index + 1}`}>{(props) => <select {...props} value={action.kind} onChange={(e) => change(index, { kind: e.target.value, target: "" })}>{Object.entries(ACTIONS).map(([k, text]) => <option key={k} value={k}>{text}</option>)}</select>}</Field>
                  <Field label="Applied to">{(props) => <select {...props} required value={action.target} onChange={(e) => change(index, { target: e.target.value })}><option value="">{view.isPending ? "Loading…" : "Choose"}</option>{choices(action.kind).map((n) => <option key={n.id} value={n.id}>{n.label}</option>)}</select>}</Field>
                </div>
              ))}
              {actions.length < 5 && <div><button type="button" className="btn" onClick={() => setActions([...actions, { kind: "patch", target: "" }])}>Add another change</button></div>}
              {run.error && <ErrorNotice error={run.error} />}
            </>
          )}
        </div>
        <footer>
          {result ? <button type="button" className="btn btn-primary" onClick={onClose}>Done</button> : <><button type="button" className="btn" onClick={onClose}>Cancel</button><button type="submit" className="btn btn-primary" disabled={run.isPending || !view.data}>Run simulation</button></>}
        </footer>
      </form>
    </Dialog>
  );
}

/* --- remediation --- */

const SAYS: Record<string, [string, string]> = {
  not_rechecked: ["candidate", "Not rechecked since the change"],
  still_open: ["disputed", "Newer evidence still shows it"],
  partially_verified: ["modified", "Newer evidence shows part of it"],
  no_longer_observed: ["good", "No longer observed"],
};

export function RemediationsPage() {
  const { base, can } = useWorkspace();
  const client = useQueryClient();
  const simulation = new URLSearchParams(window.location.search).get("simulation");
  const [creating, setCreating] = useState(Boolean(simulation));
  const [step, setStep] = useState<{ fix: Remediation; status: string } | null>(null);
  const fixes = useQuery({ queryKey: [base, "remediations"], queryFn: ({ signal }) => get<Remediation[]>(`${base}/remediations`, signal) });
  return (
    <div className="page">
      <PageHeader title="Remediation" actions={can("finding.review") && <button type="button" className="btn btn-primary" onClick={() => setCreating(true)}>Propose a fix</button>}>
        Fixes are carried out by their owners, outside this platform. A fix counts as verified only when newer evidence no longer shows the finding.
      </PageHeader>
      <QueryView query={fixes} what="fixes">
        {(rows) => rows.length ? rows.map((fix) => (
          <Panel key={fix.id} title={fix.title} actions={can("finding.review") && <span className="row">{fix.next_steps.filter((s) => !["approved", "rejected"].includes(s) || can("remediation.approve")).map((s) => <button key={s} type="button" className="btn" disabled={s === "verified" && fix.evidence_says !== "no_longer_observed"} title={s === "verified" && fix.evidence_says !== "no_longer_observed" ? "Needs a newer scan that no longer shows the finding" : undefined} onClick={() => setStep({ fix, status: s })}>{label(s)}</button>)}</span>}>
            <div className="stack">
              <p className="wrap">{fix.action}</p>
              <Facts items={[
                ["Status", label(fix.status)],
                ["Evidence says", <Status value={SAYS[fix.evidence_says]![0]} text={SAYS[fix.evidence_says]![1]} />],
                ["Owner", fix.owner || "Not set"],
                ["Findings", <>{fix.findings.map((f) => <div key={f.id}><Link to={`/findings/${f.id}`} className="mono">{f.key}</Link></div>)}</>],
                ["Simulated effect", fix.expected.paths_before === undefined ? "Not simulated" : `${fix.expected.paths_before} to ${fix.expected.paths_after} paths`],
                ["Implemented", <Time value={fix.implemented_at} />],
              ]} />
              {fix.history.length > 0 && <ol className="bullets small">{fix.history.map((h) => <li key={h.at} className="wrap">{formatDate(h.at)}: {h.actor} set {label(h.to).toLowerCase()}. {h.reason}</li>)}</ol>}
            </div>
          </Panel>
        )) : <div className="panel"><p className="empty">No fix has been proposed.</p></div>}
      </QueryView>
      {creating && <ProposeDialog simulation={simulation} onClose={() => setCreating(false)} />}
      {step && (
        <ReasonDialog title={`Mark as ${label(step.status).toLowerCase()}?`} action="Save" onClose={() => setStep(null)} onSubmit={async (reason) => {
          await post(`${base}/remediations/${step.fix.id}`, { status: step.status, reason });
          await client.invalidateQueries({ queryKey: [base] });
        }}><p className="wrap">{step.fix.title}</p></ReasonDialog>
      )}
    </div>
  );
}

function ProposeDialog({ simulation, onClose }: { simulation: string | null; onClose: () => void }) {
  const { base } = useWorkspace();
  const client = useQueryClient();
  const [form, setForm] = useState({ title: "", action: "", owner: "", finding: "" });
  const findings = useQuery({ queryKey: [base, "open-findings"], queryFn: () => get<Page<Finding>>(`${base}/findings?page_size=200`) });
  const save = useMutation({
    mutationFn: () => post(`${base}/remediations`, { title: form.title, action: form.action, owner: form.owner, finding_ids: [form.finding], ...(simulation ? { simulation_id: simulation } : {}) }),
    onSuccess: async () => { await client.invalidateQueries({ queryKey: [base, "remediations"] }); onClose(); },
  });
  return (
    <Dialog title="Propose a fix" onClose={onClose} dirty={form.title.length > 0}>
      <form onSubmit={(e) => { e.preventDefault(); if (!save.isPending) save.mutate(); }}>
        <div className="body stack">
          <Field label="Finding">{(props) => <select {...props} required value={form.finding} onChange={(e) => { const f = findings.data?.items.find((x) => x.id === e.target.value); setForm({ ...form, finding: e.target.value, title: form.title || (f ? `Fix ${f.key} on ${f.asset_name}` : "") }); }}><option value="">{findings.isPending ? "Loading…" : "Choose a finding"}</option>{findings.data?.items.map((f) => <option key={f.id} value={f.id}>{f.key} on {f.asset_name}</option>)}</select>}</Field>
          <Field label="Title">{(props) => <input {...props} required minLength={3} maxLength={300} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />}</Field>
          <Field label="What should be done">{(props) => <textarea {...props} required minLength={3} maxLength={2000} value={form.action} onChange={(e) => setForm({ ...form, action: e.target.value })} />}</Field>
          <Field label="Owner (optional)">{(props) => <input {...props} maxLength={200} value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} />}</Field>
          {save.error && <ErrorNotice error={save.error} />}
        </div>
        <footer><button type="button" className="btn" onClick={onClose}>Cancel</button><button type="submit" className="btn btn-primary" disabled={save.isPending}>Propose fix</button></footer>
      </form>
    </Dialog>
  );
}

/* --- monitoring --- */

export function MonitoringPage() {
  const { base, can, org } = useWorkspace();
  const client = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [acting, setActing] = useState<{ row: Schedule; action: string } | null>(null);
  const schedules = useQuery({ queryKey: [base, "schedules"], queryFn: ({ signal }) => get<Schedule[]>(`${base}/schedules`, signal), refetchInterval: 5_000 });
  const notices = useQuery({ queryKey: [base, "notifications"], queryFn: ({ signal }) => get<Notification[]>(`${base}/notifications`, signal), refetchInterval: 15_000 });
  const clear = useMutation({ mutationFn: () => post(`${base}/notifications/acknowledge`), onSuccess: () => client.invalidateQueries({ queryKey: [base, "notifications"] }) });
  const lab = org.data_mode === "LOCAL_LAB";
  const manage = can("scope.manage") && lab;
  return (
    <div className="page">
      <PageHeader title="Monitoring" actions={manage && <button type="button" className="btn btn-primary" onClick={() => setCreating(true)}>New schedule</button>}>
        Repeat scans, every 48 hours by default. A schedule is not permission: each run checks approval, kill switches, budgets and quiet hours first.
      </PageHeader>
      <Panel title="Schedules" flush>
        {lab ? (
          <QueryView query={schedules} what="schedules">
            {(rows) => rows.length ? (
              <DataTable
                caption="Schedules"
                rows={rows}
                columns={[
                  { key: "scope", title: "Scope", render: (r) => <>{r.scope}<div className="small muted">{label(r.profile)}</div></> },
                  { key: "cadence", title: "Cadence", render: (r) => <>Every {r.interval_hours} h<div className="small muted">up to {r.jitter_minutes} min later{r.quiet_start && `, quiet ${r.quiet_start} to ${r.quiet_end} UTC`}</div></> },
                  { key: "state", title: "State", render: (r) => r.hold_reason ? <><Status value="disputed" text="On hold" /><div className="small wrap">{r.hold_reason}</div></> : <Status value={r.enabled ? "active" : "cancelled"} text={r.enabled ? "Enabled" : "Disabled"} /> },
                  { key: "next", title: "Next run", render: (r) => r.enabled && !r.hold_reason ? <Time value={r.next_run_at} /> : <span className="muted">None</span> },
                  { key: "last", title: "Last run", render: (r) => r.last_job_id ? <><Link to={`/jobs/${r.last_job_id}`}>{label(r.last_job_status)}</Link><div className="small muted"><Time value={r.last_run_at} /></div></> : <span className="muted">{r.last_outcome || "Not run yet"}</span> },
                  ...(manage ? [{ key: "act", title: "Change", render: (r: Schedule) => <span className="row">{r.hold_reason ? <button type="button" className="btn btn-quiet" onClick={() => setActing({ row: r, action: "release" })}>Release hold</button> : <><button type="button" className="btn btn-quiet" disabled={!r.enabled} onClick={() => setActing({ row: r, action: "run_soon" })}>Run now</button><button type="button" className="btn btn-quiet" onClick={() => setActing({ row: r, action: r.enabled ? "disable" : "enable" })}>{r.enabled ? "Disable" : "Enable"}</button></>}</span> }] : []),
                ]}
              />
            ) : <p className="empty">No schedule exists, so nothing runs by itself.</p>}
          </QueryView>
        ) : <p className="empty">This workspace is never scanned, so it has no schedules.</p>}
      </Panel>
      <Panel title="Notifications" flush actions={Boolean(notices.data?.length) && can("finding.review") && <button type="button" className="btn" disabled={clear.isPending} onClick={() => clear.mutate()}>Mark all as read</button>}>
        <QueryView query={notices} what="notifications">
          {(rows) => rows.length ? (
            <DataTable caption="Notifications" rows={rows} columns={[
              { key: "at", title: "Time", render: (n) => <Time value={n.at} /> },
              { key: "kind", title: "About", render: (n) => label(n.kind) },
              { key: "message", title: "Message", render: (n) => <span className="wrap">{n.message}</span> },
              { key: "link", title: "Record", render: (n) => (n.link ? <Link to={n.link}>Open</Link> : "None") },
            ]} />
          ) : <p className="empty">Nothing new.</p>}
        </QueryView>
      </Panel>
      {creating && <ScheduleDialog onClose={() => setCreating(false)} />}
      {acting && (
        <ReasonDialog title={`${{ release: "Release the hold on", run_soon: "Run", disable: "Disable", enable: "Enable" }[acting.action]} this schedule?`} action="Continue" onClose={() => setActing(null)} onSubmit={async (reason) => {
          await post(`${base}/schedules/${acting.row.id}`, { action: acting.action, reason });
          await client.invalidateQueries({ queryKey: [base] });
        }}>
          {acting.action === "release" && <Notice tone="warning">It was held because: {acting.row.hold_reason}. Release it only after that is resolved with the target's owner.</Notice>}
        </ReasonDialog>
      )}
    </div>
  );
}

function ScheduleDialog({ onClose }: { onClose: () => void }) {
  const { base } = useWorkspace();
  const client = useQueryClient();
  const scopes = useQuery({ queryKey: [base, "scopes"], queryFn: () => get<Scope[]>(`${base}/scopes`) });
  const [form, setForm] = useState({ scope_id: "", profile: "LOW_IMPACT_DISCOVERY", interval_hours: "48", jitter_minutes: "30", quiet_start: "", quiet_end: "" });
  const save = useMutation({
    mutationFn: () => post(`${base}/schedules`, { ...form, interval_hours: Number(form.interval_hours), jitter_minutes: Number(form.jitter_minutes) }),
    onSuccess: async () => { await client.invalidateQueries({ queryKey: [base, "schedules"] }); onClose(); },
  });
  const input = (name: keyof typeof form, text: string, extra: React.ComponentProps<"input">) => <Field label={text}>{(props) => <input {...props} {...extra} value={form[name]} onChange={(e) => setForm({ ...form, [name]: e.target.value })} />}</Field>;
  return (
    <Dialog title="New schedule" onClose={onClose} dirty={Boolean(form.scope_id)}>
      <form onSubmit={(e) => { e.preventDefault(); if (!save.isPending) save.mutate(); }}>
        <div className="body stack">
          <div className="form-grid">
            <Field label="Scope">{(props) => <select {...props} required value={form.scope_id} onChange={(e) => setForm({ ...form, scope_id: e.target.value })}><option value="">Choose a scope</option>{scopes.data?.filter((s) => s.status === "active").map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>}</Field>
            <Field label="Profile">{(props) => <select {...props} value={form.profile} onChange={(e) => setForm({ ...form, profile: e.target.value })}><option value="LOW_IMPACT_DISCOVERY">Low-impact discovery</option><option value="LAB_ACTIVE_TEST">Lab active test</option></select>}</Field>
            {input("interval_hours", "Every (hours)", { type: "number", min: 1, max: 720, required: true })}
            {input("jitter_minutes", "Random delay up to (minutes)", { type: "number", min: 0, max: 240, required: true })}
            {input("quiet_start", "Quiet from (UTC, optional)", { type: "time" })}
            {input("quiet_end", "Quiet until (UTC, optional)", { type: "time" })}
          </div>
          {save.error && <ErrorNotice error={save.error} />}
        </div>
        <footer><button type="button" className="btn" onClick={onClose}>Cancel</button><button type="submit" className="btn btn-primary" disabled={save.isPending}>Create schedule</button></footer>
      </form>
    </Dialog>
  );
}

/* --- reports --- */

const REPORTS: [string, string, string][] = [
  ["executive", "Executive summary", "Open risk, the top ten findings, choke points and providers"],
  ["vulnerability", "Vulnerability review", "Every open finding with its assessment"],
  ["third-party", "Third-party dependencies", "Providers, dependent assets and concentration"],
  ["threat", "Threat correlation", "Indicators that match stored assets"],
  ["choke-point", "ChokePoint analysis", "Candidates, fix order and model assumptions"],
];

export function ReportsPage() {
  const { can, org } = useWorkspace();
  return (
    <div className="page">
      <PageHeader title="Reports">Each report states its data range, sources and limits. Creating one is recorded in the audit trail. Print it or save it as a PDF from the browser.</PageHeader>
      {org.data_mode === "SYNTHETIC" && <Notice tone="warning">Reports from this workspace carry a simulated-data mark.</Notice>}
      {can("data.export") ? (
        <div className="panel"><DataTable caption="Reports" rows={REPORTS.map(([id, name, text]) => ({ id, name, text }))} columns={[
          { key: "name", title: "Report", render: (r) => <Link to={`/reports/${r.id}`}>{r.name}</Link> },
          { key: "text", title: "Contents", render: (r) => r.text },
        ]} /></div>
      ) : <Notice tone="warning">Your role can read the screens but cannot create reports.</Notice>}
    </div>
  );
}

export function ReportPage() {
  const { base } = useWorkspace();
  const { kind = "" } = useParams();
  const report = useQuery({ queryKey: [base, "report", kind], queryFn: ({ signal }) => get<Report>(`${base}/reports/${kind}`, signal), staleTime: Infinity });
  const title = REPORTS.find(([id]) => id === kind)?.[1] ?? "Report";
  return (
    <div className="page report">
      <PageHeader title={title} crumbs={[["Reports", "/reports"]]} actions={<button type="button" className="btn btn-primary no-print" disabled={!report.data} onClick={() => window.print()}>Print or save as PDF</button>} />
      <QueryView query={report} what="the report">
        {(r) => (
          <>
            {r.simulated && <div className="watermark" role="note">SIMULATED DATA. This organisation and its findings are invented.</div>}
            <div className="panel"><div className="body"><Facts items={[
              ["Workspace", r.workspace], ["Data label", label(r.data_mode)], ["Generated", formatDate(r.generated_at)], ["Generated by", r.generated_by],
              ["Data from", formatDate(r.data_from)], ["Data to", formatDate(r.data_to)], ["Assets covered", r.asset_count], ["Risk formula", r.risk_formula],
            ]} /></div></div>
            <Panel title="Open findings"><Facts items={[...Object.entries(r.summary.by_band).map(([band, n]) => [band, n] as [string, number]), ["Need validation", r.summary.needs_validation], ["Unassigned", r.summary.unassigned], ["Overdue", r.summary.overdue]]} /></Panel>
            {r.findings && <Panel title={kind === "executive" ? "Highest risk" : "Findings"} flush>{r.findings.length ? <DataTable caption="Findings" rows={r.findings} columns={[
              { key: "risk", title: "Risk", render: (f) => <Severity value={f.risk_override || f.risk_band} /> }, { key: "key", title: "Finding", render: (f) => <span className="mono">{f.key}</span> },
              { key: "asset", title: "Asset", render: (f) => <span className="mono">{f.asset_name}</span> }, { key: "product", title: "Product", render: (f) => `${f.product} ${f.detected_version}`.trim() || "Configuration" },
              { key: "applies", title: "Applies?", render: (f) => `${label(f.applicability)}, ${f.confidence.toLowerCase()} confidence` }, { key: "review", title: "Review", render: (f) => label(f.review_status) },
            ]} /> : <p className="empty">No open findings.</p>}</Panel>}
            {r.choke_points && r.choke_points.candidates.length > 0 && <Panel title="Choke points" flush><DataTable caption="Choke points" rows={r.choke_points.candidates.slice(0, 10)} columns={[
              { key: "label", title: "Asset", render: (c) => <span className="mono">{c.label}</span> }, { key: "share", title: "Share of path weight", numeric: true, render: (c) => percent(c.weight_share) },
              { key: "paths", title: "Paths", numeric: true, render: (c) => c.paths }, { key: "services", title: "Services", render: (c) => c.services.join(", ") },
            ]} /></Panel>}
            {r.third_parties && <Panel title="Third parties" flush>{r.third_parties.length ? <DataTable caption="Third parties" rows={r.third_parties} columns={[
              { key: "name", title: "Provider", render: (t) => t.name }, { key: "category", title: "Category", render: (t) => t.category }, { key: "identity", title: "Identity", render: (t) => label(t.identity) },
              { key: "assets", title: "Dependent assets", numeric: true, render: (t) => t.dependent_assets.length }, { key: "services", title: "Services", render: (t) => t.services.join(", ") || "None mapped" },
            ]} /> : <p className="empty">No third party was identified.</p>}</Panel>}
            {r.indicators && <Panel title="Matched indicators" flush>{r.indicators.length ? <DataTable caption="Matched indicators" rows={r.indicators} columns={[
              { key: "value", title: "Indicator", render: (i) => <span className="mono">{i.value}</span> }, { key: "claim", title: "Claim", render: (i) => <>{label(i.claim_status)} <Tag>{i.handling}</Tag></> },
              { key: "source", title: "Source", render: (i) => i.source }, { key: "match", title: "Match", render: (i) => i.matches.map((m) => <div key={m.id} className="wrap">{m.asset}: {m.explanation} ({label(m.status)})</div>) },
            ]} /> : <p className="empty">No indicator matches a stored asset.</p>}</Panel>}
            <Panel title="Limits of this report"><ul className="bullets">{r.limitations.map((text) => <li key={text}>{text}</li>)}</ul></Panel>
          </>
        )}
      </QueryView>
    </div>
  );
}
