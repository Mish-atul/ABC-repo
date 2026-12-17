import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { type ReactNode, useEffect, useId, useState } from "react";
import { useSearchParams } from "react-router";
import { download, get, type Page } from "../lib/api";
import { label } from "../lib/format";
import { useWorkspace } from "../lib/session";
import { ErrorNotice, Loading, Notice, PageHeader } from "./ui";

export type Column<T> = { key: string; title: string; render: (row: T) => ReactNode; sort?: string; numeric?: boolean };
export type Filter = { name: string; title: string; options: string[] };

export function DataTable<T extends { id: string }>({
  caption,
  columns,
  rows,
  sort,
  onSort,
}: {
  caption: string;
  columns: Column<T>[];
  rows: T[];
  sort?: string;
  onSort?: (value: string) => void;
}) {
  return (
    // Focusable so keyboard users can scroll a wide table sideways.
    <div className="table-wrap" tabIndex={0} role="region" aria-label={caption}>
      <table className="data-table">
        <caption className="visually-hidden">{caption}</caption>
        <thead>
          <tr>
            {columns.map((column) => {
              const current = column.sort && sort?.replace(/^-/, "") === column.sort;
              const descending = sort?.startsWith("-");
              return (
                <th
                  key={column.key}
                  scope="col"
                  className={column.numeric ? "num" : undefined}
                  aria-sort={current ? (descending ? "descending" : "ascending") : undefined}
                >
                  {column.sort && onSort ? (
                    <button
                      type="button"
                      className="sort"
                      data-active={Boolean(current)}
                      onClick={() => onSort(current && !descending ? `-${column.sort}` : column.sort!)}
                    >
                      {column.title}
                      <span aria-hidden="true">{current ? (descending ? "↓" : "↑") : ""}</span>
                    </button>
                  ) : (
                    column.title
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id}>
              {columns.map((column) => (
                <td key={column.key} data-label={column.title} className={column.numeric ? "num" : undefined}>
                  <div>{column.render(row)}</div>
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const RESERVED = new Set(["page", "sort", "evidence"]);

export function ListPage<T extends { id: string }>({
  title,
  intro,
  resource,
  columns,
  filters,
  searchLabel,
  defaultSort,
  empty,
  actions,
  exportable,
  refetchInterval,
  notice,
}: {
  title: string;
  intro: ReactNode;
  resource: string;
  columns: Column<T>[];
  filters: Filter[];
  searchLabel?: string;
  defaultSort: string;
  empty: ReactNode;
  actions?: ReactNode;
  exportable?: boolean;
  refetchInterval?: (rows: T[]) => number | false;
  notice?: ReactNode;
}) {
  const { base, can } = useWorkspace();
  const [params, setParams] = useSearchParams();
  const searchId = useId();
  const [draft, setDraft] = useState(params.get("q") ?? "");
  const q = params.get("q") ?? "";

  // The URL is the source of truth, so back, refresh and shared links keep the same view.
  const update = (changes: Record<string, string>) =>
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      for (const [key, value] of Object.entries(changes)) value ? next.set(key, value) : next.delete(key);
      if (!("page" in changes)) next.delete("page");
      return next;
    });

  useEffect(() => setDraft(q), [q]);
  useEffect(() => {
    if (draft === q) return;
    const timer = setTimeout(() => update({ q: draft }), 300);
    return () => clearTimeout(timer);
  }, [draft]);

  const sort = params.get("sort") ?? defaultSort;
  const page = Math.max(1, Number.parseInt(params.get("page") ?? "1", 10) || 1);
  const active = [...params].filter(([name, value]) => !RESERVED.has(name) && value);
  const query = new URLSearchParams(active);
  query.set("sort", sort);
  const list = useQuery({
    queryKey: [base, resource, query.toString(), page],
    queryFn: ({ signal }) => get<Page<T>>(`${base}/${resource}?${query}&page=${page}&page_size=50`, signal),
    placeholderData: (previous, previousQuery) =>
      previousQuery?.queryKey[0] === base ? keepPreviousData(previous) : undefined,
    refetchInterval: ({ state }) => (state.data && refetchInterval ? refetchInterval(state.data.items) : false),
  });
  const csv = useMutation({ mutationFn: () => download(`${base}/${resource}.csv?${query}`) });
  const names = Object.fromEntries(filters.map((f) => [f.name, f.title]));
  const data = list.data;
  const pages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <div className="page">
      <PageHeader
        title={title}
        actions={
          <>
            {exportable && can("data.export") && (
              <button type="button" className="btn" disabled={csv.isPending || !data?.total} onClick={() => csv.mutate()}>
                {csv.isPending ? "Exporting…" : "Export CSV"}
              </button>
            )}
            {actions}
          </>
        }
      >
        {intro}
      </PageHeader>
      {notice}
      {csv.error && <ErrorNotice error={csv.error} />}
      <div className="stack-s">
        <div className="filters" role="group" aria-label="Filters">
          {searchLabel && (
            <div className="field wide">
              <label htmlFor={searchId}>{searchLabel}</label>
              <input id={searchId} type="search" maxLength={200} value={draft} onChange={(e) => setDraft(e.target.value)} />
            </div>
          )}
          {/* Phones show records instead of columns, so the sortable headers are replaced by this. */}
          <div className="field phone-sort">
            <label htmlFor={`${searchId}-sort`}>Sort by</label>
            <select id={`${searchId}-sort`} value={sort} onChange={(e) => update({ sort: e.target.value })}>
              {columns.flatMap((c) =>
                c.sort
                  ? [
                      <option key={c.sort} value={c.sort}>{`${c.title}, ascending`}</option>,
                      <option key={`-${c.sort}`} value={`-${c.sort}`}>{`${c.title}, descending`}</option>,
                    ]
                  : [],
              )}
            </select>
          </div>
          {filters.map((filter) => (
            <FilterSelect key={filter.name} filter={filter} value={params.get(filter.name) ?? ""} onChange={(v) => update({ [filter.name]: v })} />
          ))}
        </div>
        {active.length > 0 && (
          <div className="active-filters">
            <span className="muted">Active filters</span>
            {active.map(([name, value]) => (
              <span className="chip" key={name}>
                {name === "q" ? "Search" : (names[name] ?? label(name))}: {name === "q" || name.endsWith("_id") ? value : label(value)}
                <button type="button" aria-label={`Remove filter ${names[name] ?? label(name)}`} onClick={() => update({ [name]: "" })}>
                  ✕
                </button>
              </span>
            ))}
            <button
              type="button"
              className="btn btn-quiet"
              onClick={() => update(Object.fromEntries(active.map(([name]) => [name, ""])))}
            >
              Clear all
            </button>
          </div>
        )}
      </div>
      <div className="panel">
        {list.error && !data ? (
          <div style={{ padding: 16 }}>
            <ErrorNotice error={list.error} retry={() => void list.refetch()} />
          </div>
        ) : !data ? (
          <Loading what={title.toLowerCase()} rows={10} />
        ) : (
          <>
            {list.error && (
              <Notice tone="warning" role="status">
                Showing the last loaded data. Refresh failed: {list.error.message}
              </Notice>
            )}
            {data.items.length > 0 ? (
              <DataTable caption={title} columns={columns} rows={data.items} sort={sort} onSort={(value) => update({ sort: value })} />
            ) : (
              <div className="empty">{data.total > 0 ? "This page is past the end of the results." : active.length ? "No records match the active filters." : empty}</div>
            )}
            <div className="pager">
              <span role="status">
                {data.total === 0
                  ? "0 records"
                  : data.items.length
                    ? `${(page - 1) * data.page_size + 1}–${(page - 1) * data.page_size + data.items.length} of ${data.total}`
                    : `${data.total} records`}
                {list.isFetching && list.isPlaceholderData ? " · updating" : ""}
              </span>
              {(pages > 1 || page > 1) && (
                <span className="row">
                  <button type="button" className="btn" disabled={page <= 1} onClick={() => update({ page: String(Math.min(page - 1, pages)) })}>
                    Previous
                  </button>
                  Page {page} of {pages}
                  <button type="button" className="btn" disabled={page >= pages} onClick={() => update({ page: String(page + 1) })}>
                    Next
                  </button>
                </span>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function FilterSelect({ filter, value, onChange }: { filter: Filter; value: string; onChange: (value: string) => void }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{filter.title}</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">All</option>
        {filter.options.map((option) => (
          <option key={option} value={option}>
            {label(option)}
          </option>
        ))}
      </select>
    </div>
  );
}
