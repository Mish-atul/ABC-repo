import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { ListPage } from "../src/components/ListPage";
import { EvidenceLink, Status } from "../src/components/ui";
import { ApiError, post, setCsrf, setSignedOutHandler } from "../src/lib/api";
import { asText, formatAge, formatDuration, label } from "../src/lib/format";

vi.mock("../src/lib/session", () => ({ useWorkspace: () => ({ base: "/organisations/o1", can: () => true }) }));

type Row = { id: string; name: string };
const reply = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const calls: string[] = [];
let answer: (url: URL) => Response;

beforeEach(() => {
  calls.length = 0;
  vi.stubGlobal("fetch", async (input: string) => {
    calls.push(input);
    return answer(new URL(input, "http://x"));
  });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function list(url = "/") {
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={[url]}>
        <ListPage<Row>
          title="Things"
          intro=""
          resource="things"
          defaultSort="name"
          searchLabel="Search things"
          exportable
          columns={[{ key: "name", title: "Name", sort: "name", render: (r) => r.name }]}
          filters={[{ name: "kind", title: "Kind", options: ["web_application", "brand_new_kind"] }]}
          empty="Nothing was collected."
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

test("labels known and future backend values", () => {
  expect(label("web_application")).toBe("Web application");
  expect(label("some_future_state")).toBe("Some future state");
  expect(label("")).toBe("Unknown");
  render(<Status value="some_future_state" />);
  expect(screen.getByText("Some future state")).toBeTruthy();
  cleanup();
  const neutral = render(<Status value="some_future_state" />).container.querySelector("svg")!.innerHTML;
  cleanup();
  expect(render(<Status value="good" text="Permitted" />).container.querySelector("svg")!.innerHTML).not.toBe(neutral);
});

test("formats ages, durations and untrusted values", () => {
  const now = Date.parse("2026-12-17T10:00:00Z");
  expect(formatAge("2026-12-17T09:59:50Z", now)).toBe("just now");
  expect(formatAge("2026-12-17T09:59:00Z", now)).toBe("1 minute ago");
  expect(formatAge("2026-12-14T10:00:00Z", now)).toBe("3 days ago");
  expect(formatAge(null)).toBe("never");
  expect(formatDuration("2026-12-17T10:00:00Z", "2026-12-17T10:00:03Z")).toBe("3.0 s");
  expect(formatDuration(null, null)).toBe("Not started");
  expect(asText({ a: [1, "<b>"], b: false })).toBe("A: 1, <b>; B: No");
  expect(asText(null)).toBe("Not recorded");
  expect(asText(0)).toBe("0");
});

test("empty, filtered-empty and error states are different", async () => {
  answer = () => reply({ items: [], total: 0, page: 1, page_size: 50 });
  list();
  expect(await screen.findByText("Nothing was collected.")).toBeTruthy();
  cleanup();
  list("/?kind=web_application");
  expect(await screen.findByText("No records match the active filters.")).toBeTruthy();
  cleanup();
  answer = () => reply({ error: { code: "X", message: "Broken upstream", correlation_id: "corr_1" } }, 500);
  list();
  expect((await screen.findByRole("alert")).textContent).toContain("Broken upstream");
  expect(screen.getByText("corr_1")).toBeTruthy();
  expect(screen.queryByText("Nothing was collected.")).toBeNull();
});

test("filters reach the API, show as chips and reset the page", async () => {
  answer = (url) => reply({ items: [{ id: "1", name: "Row" }], total: 120, page: Number(url.searchParams.get("page")), page_size: 50 });
  list("/?page=3");
  await screen.findByText("Page 3 of 3");
  await userEvent.selectOptions(screen.getByLabelText("Kind"), "brand_new_kind");
  await screen.findByText("Page 1 of 3");
  expect(calls.at(-1)).toContain("kind=brand_new_kind");
  expect(calls.at(-1)).toContain("page=1");
  await userEvent.click(screen.getByRole("button", { name: "Remove filter Kind" }));
  await vi.waitFor(() => expect(calls.at(-1)).not.toContain("kind="));
});

test("collected content is rendered as text, never as markup", async () => {
  answer = () => reply({ items: [{ id: "1", name: "<img src=x onerror=alert(1)>" }], total: 1, page: 1, page_size: 50 });
  const { container } = list();
  expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeTruthy();
  expect(container.querySelector("img")).toBeNull();
});

test("evidence links keep the current filters", () => {
  render(
    <MemoryRouter initialEntries={["/endpoints?basis=observed"]}>
      <EvidenceLink id="e1" />
    </MemoryRouter>,
  );
  expect(screen.getByRole("link").getAttribute("href")).toBe("/endpoints?basis=observed&evidence=e1");
});

test("the client sends CSRF, reports refusals and handles sign-out", async () => {
  const fetcher = vi.fn(async (_url: string, _init?: RequestInit) => reply({ ok: 1 }));
  vi.stubGlobal("fetch", fetcher);
  setCsrf("token-1");
  await post("/x", { a: 1 });
  expect((fetcher.mock.calls[0]![1]!.headers as Record<string, string>)["X-CSRF-Token"]).toBe("token-1");
  const signedOut = vi.fn();
  setSignedOutHandler(signedOut);
  fetcher.mockResolvedValueOnce(reply({ error: { code: "NOT_AUTHENTICATED", message: "Sign in" } }, 401));
  await expect(post("/x")).rejects.toMatchObject({ status: 401, code: "NOT_AUTHENTICATED" });
  expect(signedOut).toHaveBeenCalledOnce();
  fetcher.mockRejectedValueOnce(new TypeError("network"));
  await expect(post("/x")).rejects.toBeInstanceOf(ApiError);
});
