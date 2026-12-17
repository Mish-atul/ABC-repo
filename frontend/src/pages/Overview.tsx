import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { Notice, PageHeader, Panel, QueryView, Status, Time } from "../components/ui";
import { get, type Overview } from "../lib/api";
import { formatDate, label } from "../lib/format";
import { useWorkspace } from "../lib/session";

const METRICS: [keyof Overview["metrics"], string, string][] = [
  ["assets", "Assets", "/assets"],
  ["new_assets", "Seen in one scan only", "/assets?lifecycle_status=newly_discovered"],
  ["needs_review", "Need ownership review", "/assets?needs_review=true"],
  ["endpoints", "Endpoints", "/endpoints"],
  ["unknown_environment", "Environment unknown", "/assets?environment=Unknown"],
];

export function OverviewPage() {
  const { base, org } = useWorkspace();
  const overview = useQuery({
    queryKey: [base, "overview"],
    queryFn: ({ signal }) => get<Overview>(`${base}/overview`, signal),
    refetchInterval: ({ state }) => (state.data?.active_jobs ? 2_000 : 30_000),
  });
  const passive = org.data_mode === "PUBLIC_SEED";
  return (
    <div className="page">
      <PageHeader title="Exposure overview">
        {org.name}. {org.description}
      </PageHeader>
      <QueryView query={overview} what="the overview">
        {(data) => (
          <>
            {data.metrics.assets === 0 && (
              <Notice>
                {passive ? (
                  <>
                    This workspace has no records yet. <Link to="/import">Import a seed file</Link> to add public facts with their sources.
                  </>
                ) : (
                  <>
                    Nothing has been discovered yet, so the counts below are real zeros. <Link to="/scopes">Start a lab scan</Link> to build the inventory.
                  </>
                )}
              </Notice>
            )}
            <nav className="metrics" aria-label="Inventory counts">
              {METRICS.map(([key, name, to]) => (
                <Link key={key} to={to}>
                  <strong>{data.metrics[key].toLocaleString("en-IN")}</strong>
                  <span>{passive && key === "new_assets" ? "New records" : name}</span>
                </Link>
              ))}
            </nav>
            <div className="cols">
              <div className="stack">
                <Panel title="Recent changes" flush>
                  {data.recent_changes.length ? (
                    <ChangeTable rows={data.recent_changes} />
                  ) : (
                    <p className="empty">
                      {passive
                        ? "Changes come from comparing scans. This workspace is never scanned."
                        : "No differences found. Changes appear after two scans of the same scope with the same profile."}
                    </p>
                  )}
                </Panel>
                <Panel title="Recent jobs" actions={<Link to="/jobs">All jobs</Link>} flush>
                  {data.recent_jobs.length ? (
                    <div className="table-wrap" tabIndex={0} role="region" aria-label="Recent jobs table">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th scope="col">Job</th>
                            <th scope="col">Status</th>
                            <th scope="col" className="num">
                              Requests
                            </th>
                            <th scope="col">Created</th>
                          </tr>
                        </thead>
                        <tbody>
                          {data.recent_jobs.map((job) => (
                            <tr key={job.id}>
                              <td data-label="Job">
                                <Link to={`/jobs/${job.id}`}>{label(job.profile)}</Link>
                              </td>
                              <td data-label="Status">
                                <Status value={job.status} />
                              </td>
                              <td data-label="Requests" className="num">
                                {job.request_count}
                              </td>
                              <td data-label="Created">
                                <Time value={job.created_at} age />
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <p className="empty">No job has run in this workspace.</p>
                  )}
                </Panel>
              </div>
              <div className="stack">
                <Panel title="Assets by type">
                  {data.assets_by_type.length ? (
                    <div className="bars">
                      {data.assets_by_type.map((row) => (
                        <Link key={row.type} to={`/assets?asset_type=${row.type}`}>
                          <span className="bar-name">{label(row.type)}</span>
                          <span aria-hidden="true">
                            <span
                              className="bar"
                              style={{ display: "block", width: `${(100 * row.count) / Math.max(...data.assets_by_type.map((r) => r.count))}%` }}
                            />
                          </span>
                          <span className="num">{row.count}</span>
                        </Link>
                      ))}
                    </div>
                  ) : (
                    <p className="muted">No assets to count.</p>
                  )}
                </Panel>
                <Panel title="Evidence coverage">
                  <ul className="stack-s">
                    {(
                      [
                        ["fresh", `Contacted in the last ${data.coverage.stale_after_days} days`],
                        ["stale", `Contacted, but over ${data.coverage.stale_after_days} days ago`],
                        ["not_assessed", "Never contacted"],
                      ] as const
                    ).map(([key, name]) => (
                      <li key={key} className="spread">
                        <Link to={`/assets?freshness=${key}`}>{name}</Link>
                        <span className="num">{data.coverage[key]}</span>
                      </li>
                    ))}
                  </ul>
                  <p className="small muted" style={{ marginTop: 12 }}>
                    Never contacted means no conclusion, not low risk. External hosts stay here because they are outside the approved scope.
                  </p>
                </Panel>
                <Panel title="Last complete scan">
                  {data.last_completed_scan ? (
                    <p>
                      <Link to={`/jobs/${data.last_completed_scan.id}`}>{label(data.last_completed_scan.profile)}</Link>
                      <br />
                      {formatDate(data.last_completed_scan.finished_at)}
                    </p>
                  ) : (
                    <p className="muted">{passive ? "Not applicable to public records." : "None yet."}</p>
                  )}
                </Panel>
              </div>
            </div>
          </>
        )}
      </QueryView>
    </div>
  );
}

function ChangeTable({ rows }: { rows: Overview["recent_changes"] }) {
  return (
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Recent changes table">
      <table className="data-table">
        <thead>
          <tr>
            <th scope="col">Change</th>
            <th scope="col">Type</th>
            <th scope="col">Record</th>
            <th scope="col">Detected</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={`${row.job_id}${row.kind}${row.key}`}>
              <td data-label="Change">
                <Status value={row.change} />
              </td>
              <td data-label="Type">{label(row.kind)}</td>
              <td data-label="Record" className="mono">
                <Link to={`/jobs/${row.job_id}`}>{row.key}</Link>
              </td>
              <td data-label="Detected">
                <Time value={row.detected_at} age />
                {row.partial && <div className="small muted">Partial scan</div>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
