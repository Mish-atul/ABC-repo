import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { ListPage } from "../components/ListPage";
import { Dialog, ErrorNotice, Facts, Field, Notice, PageHeader, Panel, QueryView, Status, Time } from "../components/ui";
import { get, type Job, type JobDetail, type Limits, type Preview, post, type Scope } from "../lib/api";
import { asText, formatClock, formatDate, formatDuration, label } from "../lib/format";
import { useWorkspace } from "../lib/session";

const ACTIVE = ["queued", "running", "paused"];
const PROFILES = {
  LOW_IMPACT_DISCOVERY: "Reads the start page, links and scripts. Does not request routes it only inferred.",
  LAB_ACTIVE_TEST: "Also sends one GET to each inferred route and to four common specification paths. Lab only.",
};

export function JobsPage() {
  const { org, can } = useWorkspace();
  const passive = org.data_mode === "PUBLIC_SEED";
  return (
    <ListPage<Job>
      title="Discovery jobs"
      intro={passive ? "Passive imports into this workspace. Scans cannot run here." : "What ran, what it was allowed to touch, and why it ended. Stopped means a safety rule ended the job; failed means it broke."}
      resource="scans"
      defaultSort="-created_at"
      refetchInterval={(rows) => (rows.some((job) => ACTIVE.includes(job.status)) ? 1500 : false)}
      actions={!passive && can("scan.control") && <Link to="/scopes" className="btn btn-primary">Start a scan</Link>}
      columns={[
        { key: "profile", title: "Job", sort: "profile", render: (j) => <><Link to={`/jobs/${j.id}`}>{label(j.profile)}</Link><div className="small muted mono">{j.id.slice(0, 8)}</div></> },
        { key: "status", title: "Status", sort: "status", render: (j) => <Status value={j.status} /> },
        { key: "requests", title: "Requests", sort: "request_count", numeric: true, render: (j) => j.request_count },
        { key: "result", title: "Result", render: (j) => <Result job={j} /> },
        { key: "reason", title: "Stop reason", render: (j) => (j.stop_reason ? <span className="wrap">{j.stop_reason}</span> : <span className="muted">None</span>) },
        { key: "by", title: "Requested by", render: (j) => <span className="wrap">{j.requested_by}</span> },
        { key: "created", title: "Created", sort: "created_at", render: (j) => <Time value={j.created_at} /> },
        { key: "duration", title: "Duration", numeric: true, render: (j) => formatDuration(j.started_at, j.finished_at) },
      ]}
      filters={[
        { name: "status", title: "Status", options: ["queued", "running", "paused", "completed", "stopped", "failed", "interrupted", "cancelled"] },
        { name: "profile", title: "Type", options: ["LOW_IMPACT_DISCOVERY", "LAB_ACTIVE_TEST", "PASSIVE_IMPORT"] },
      ]}
      empty={passive ? <>Nothing has been imported. <Link to="/import">Import a seed file</Link></> : <>No job has run. <Link to="/scopes">Choose a scope to start one</Link></>}
    />
  );
}

function Result({ job }: { job: Job }) {
  const { result } = job;
  if (result.imported !== undefined) return <>{result.imported} records imported, {result.rejected?.length ?? 0} rejected</>;
  if (result.assets === undefined) return <span className="muted">{ACTIVE.includes(job.status) ? "In progress" : "Not recorded"}</span>;
  return (
    <>
      {result.assets} assets, {result.endpoints} endpoints, {result.changes} changes
      {result.partial && <div className="small">Partial: absence was not judged</div>}
    </>
  );
}

const limitFacts = (limits: Limits): [string, string][] => [
  ["Requests per job", String(limits.max_requests_per_job)],
  ["Requests per 24 hours", String(limits.max_requests_per_day)],
  ["Concurrent requests", String(limits.max_concurrency)],
  ["Minimum gap", `${limits.min_delay_ms} ms`],
  ["Crawl depth", String(limits.max_depth)],
  ["Request timeout", `${limits.timeout_seconds} s`],
];

/** Preview first, then start. The server repeats every check, so this dialog is for people, not for safety. */
export function StartScanDialog({ scope, onClose }: { scope: Scope; onClose: () => void }) {
  const { base } = useWorkspace();
  const navigate = useNavigate();
  const client = useQueryClient();
  const [profile, setProfile] = useState<keyof typeof PROFILES>("LOW_IMPACT_DISCOVERY");
  // One key per dialog: a double click or a retried request cannot create two jobs.
  const key = useRef<string>(crypto.randomUUID());
  const preview = useQuery({
    queryKey: [base, "preview", scope.id, profile],
    queryFn: () => post<Preview>(`${base}/scans/preview`, { scope_id: scope.id, profile }),
    gcTime: 0,
    staleTime: 0,
  });
  const start = useMutation({
    mutationFn: () => post<Job>(`${base}/scans`, { scope_id: scope.id, profile }, { "Idempotency-Key": `${key.current}-${profile}` }),
    onSuccess: (job) => {
      void client.invalidateQueries({ queryKey: [base] });
      navigate(`/jobs/${job.id}`);
    },
  });
  return (
    <Dialog title={`Scan ${scope.name}`} onClose={onClose}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (!start.isPending) start.mutate();
        }}
      >
        <div className="body stack">
          <Field label="Profile" hint={PROFILES[profile]}>
            {(props) => (
              <select {...props} value={profile} onChange={(e) => setProfile(e.target.value as keyof typeof PROFILES)}>
                {Object.keys(PROFILES).map((name) => <option key={name} value={name}>{label(name)}</option>)}
              </select>
            )}
          </Field>
          <QueryView query={preview} what="the preview">
            {(plan) => (
              <>
                {!plan.allowed && <Notice tone="serious" role="alert">This scan cannot start. {plan.reason}.</Notice>}
                {plan.targets.length > 0 && (
                  <div className="stack-s">
                    <h3>Exact starting {plan.targets.length === 1 ? "target" : "targets"}</h3>
                    <ul>
                      {plan.targets.map((target) => (
                        <li key={target.url} className="mono">{target.url} {target.address && <span className="muted">connects to {target.address}</span>}</li>
                      ))}
                    </ul>
                    <p className="small muted">Links and redirects that leave this host are recorded, never followed.</p>
                  </div>
                )}
                <div className="stack-s">
                  <h3>Limits</h3>
                  <Facts items={limitFacts(plan.limits)} />
                </div>
                <div className="stack-s">
                  <h3>The job stops on</h3>
                  <ul className="small">{plan.limits.stop_conditions.map((condition) => <li key={condition}>{condition}</li>)}</ul>
                </div>
                <p className="small">Approval <span className="mono">{plan.authorisation_reference}</span>, valid until {formatDate(plan.expires_at)}</p>
              </>
            )}
          </QueryView>
          {start.error && <ErrorNotice error={start.error} />}
        </div>
        <footer>
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={!preview.data?.allowed || start.isPending}>
            {start.isPending ? "Starting…" : "Start scan"}
          </button>
        </footer>
      </form>
    </Dialog>
  );
}

export function JobPage() {
  const { base, can } = useWorkspace();
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const client = useQueryClient();
  const job = useQuery({
    queryKey: [base, "job", id],
    queryFn: ({ signal }) => get<JobDetail>(`${base}/scans/${id}`, signal),
    refetchInterval: ({ state }) => (state.data && ACTIVE.includes(state.data.status) ? 1000 : false),
  });
  const control = useMutation({
    mutationFn: (action: string) => post<Job>(`${base}/scans/${id}/${action}`),
    onSuccess: (result) => {
      void client.invalidateQueries({ queryKey: [base] });
      if (result.id !== id) navigate(`/jobs/${result.id}`);
    },
  });
  const data = job.data;
  const button = (action: string, text: string, danger = false) => (
    <button type="button" className={`btn ${danger ? "btn-danger" : ""}`} disabled={control.isPending} onClick={() => control.mutate(action)}>{text}</button>
  );
  const pending = data && ACTIVE.includes(data.status) && (data.control === "stop" ? "Stopping before the next request." : data.control === "pause" && data.status === "running" ? "Pausing before the next request." : "");
  return (
    <div className="page">
      <PageHeader
        title={data ? label(data.profile) : "Job"}
        crumbs={[["Discovery jobs", "/jobs"]]}
        actions={
          data && can("scan.control") && data.scope_id ? (
            <>
              {data.status === "running" && data.control === "run" && button("pause", "Pause")}
              {data.status === "paused" && button("resume", "Resume")}
              {ACTIVE.includes(data.status) && data.control !== "stop" && button("stop", "Stop job", true)}
              {data.retryable && button("retry", "Run again as a new job")}
            </>
          ) : undefined
        }
      >
        <span className="mono small">{id}</span>
      </PageHeader>
      {control.error && <ErrorNotice error={control.error} />}
      <QueryView query={job} what="the job">
        {(item) => {
          const scope = item.scope_snapshot;
          return (
            <>
              <div role="status">
                {pending && <Notice tone="warning">{pending}</Notice>}
                {item.stop_reason && (
                  <Notice tone={item.status === "failed" ? "critical" : "serious"}>
                    <p>{item.stop_reason}</p>
                    {!item.retryable && item.status === "stopped" && <p className="small">There is no retry for this stop. Review the scope and the target before starting a new scan.</p>}
                  </Notice>
                )}
              </div>
              <div className="panel">
                <div className="body">
                  <Facts
                    items={[
                      ["Status", <Status value={item.status} />],
                      ["Requests sent", item.request_count],
                      ["Refused by ScopeGuard", item.blocked_count],
                      ["Connection errors", item.error_count],
                      ["Started", <Time value={item.started_at} />],
                      ["Duration", formatDuration(item.started_at, item.finished_at)],
                      ["Responses by status", Object.keys(item.status_histogram).length ? Object.entries(item.status_histogram).sort().map(([code, n]) => `${code}: ${n}`).join(", ") : "None"],
                      ["Requested by", item.requested_by],
                      ["Result", <Result job={item} />],
                    ]}
                  />
                  {item.retry_of && <p style={{ marginTop: 12 }}>Repeats <Link to={`/jobs/${item.retry_of}`}>an earlier job</Link></p>}
                </div>
              </div>
              <div className="cols">
                <div className="stack">
                  {item.scope_id && (
                    <Panel title={`Changes since the previous complete scan (${item.changes.length})`} flush>
                      {item.changes.length ? (
                        <div className="table-wrap" tabIndex={0} role="region" aria-label="Changes table">
                          <table className="data-table">
                            <thead><tr><th scope="col">Change</th><th scope="col">Type</th><th scope="col">Record</th><th scope="col">Before and after</th></tr></thead>
                            <tbody>
                              {item.changes.map((change) => (
                                <tr key={change.kind + change.key}>
                                  <td data-label="Change"><Status value={change.change} /></td>
                                  <td data-label="Type">{label(change.kind)}</td>
                                  <td data-label="Record" className="mono">{change.key}</td>
                                  <td data-label="Before and after" className="small wrap">
                                    {change.before && <div>Before: {asText(change.before)}</div>}
                                    {change.after && <div>After: {asText(change.after)}</div>}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      ) : (
                        <p className="empty">
                          {ACTIVE.includes(item.status)
                            ? "The comparison runs when the job ends."
                            : item.baseline_job_id
                              ? "No difference from the previous complete scan."
                              : "There is no earlier complete scan of this scope and profile to compare with."}
                        </p>
                      )}
                    </Panel>
                  )}
                  {item.result.rejected && item.result.rejected.length > 0 && (
                    <Panel title="Rejected records">
                      <ul className="stack-s">
                        {item.result.rejected.map((r) => <li key={r.index} className="wrap">Record {r.index + 1}: {r.reason}</li>)}
                      </ul>
                    </Panel>
                  )}
                  <Panel title="Event log">
                    <ol className="timeline">
                      {item.events.map((event) => (
                        <li key={event.id}>
                          <time dateTime={event.created_at} title={formatDate(event.created_at)} className="mono">{formatClock(event.created_at)}</time>
                          <span>{label(event.kind)}</span>
                          <span className="wrap">{event.message}</span>
                        </li>
                      ))}
                    </ol>
                  </Panel>
                </div>
                <Panel title="What was approved">
                  {item.scope_id && scope.limits ? (
                    <div className="stack">
                      <Facts
                        items={[
                          ["Scope", scope.name],
                          ["Approval", <span className="mono">{scope.authorisation_reference}</span>],
                          ["Approved by", scope.authorising_contact],
                          ["Valid until", <Time value={scope.expires_at ?? null} />],
                        ]}
                      />
                      <div><h3>Targets</h3>{scope.targets?.map((target) => <p key={target} className="mono">{target}</p>)}</div>
                      <div><h3>Permitted checks</h3><p>{scope.categories?.map(label).join(", ")}</p></div>
                      <Facts items={limitFacts(scope.limits)} />
                      <p className="small muted">A copy made when the job was queued. The live scope was still checked before every request.</p>
                    </div>
                  ) : (
                    <p>This was a passive import of a supplied file. It needed no scope and sent no requests.</p>
                  )}
                  <p style={{ marginTop: 12 }}><Link to={`/evidence?scan_job_id=${item.id}`}>Evidence collected by this job</Link></p>
                </Panel>
              </div>
            </>
          );
        }}
      </QueryView>
    </div>
  );
}
