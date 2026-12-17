import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Component, type ReactNode, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Route, Routes } from "react-router";
import { ErrorNotice, Loading, PageHeader } from "./components/ui";
import { ApiError } from "./lib/api";
import { WorkspaceProvider } from "./lib/session";
import { AssetPage, AssetsPage } from "./pages/Assets";
import { AuditPage, EndpointsPage, EvidencePage, TechnologiesPage } from "./pages/Inventory";
import { JobPage, JobsPage } from "./pages/Jobs";
import { OverviewPage } from "./pages/Overview";
import { HealthPage, ImportPage, ScopesPage } from "./pages/Platform";
import { Shell } from "./pages/Shell";
import { SignIn } from "./pages/SignIn";
import "./styles.css";

const client = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      // A refusal will not change by asking again; a dropped connection might.
      retry: (count, error) => count < 2 && !(error instanceof ApiError && error.status >= 400 && error.status < 500),
    },
  },
});

class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError = (error: Error) => ({ error });
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="page">
        <h1>This screen failed to load</h1>
        <ErrorNotice error={new Error("The interface hit an unexpected error. Reloading usually clears it.")} retry={() => window.location.reload()} />
      </div>
    );
  }
}

const NotFound = () => (
  <div className="page">
    <PageHeader title="Page not found">
      The address does not match any screen. <Link to="/">Go to the overview</Link>
    </PageHeader>
  </div>
);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary>
      <QueryClientProvider client={client}>
        <BrowserRouter>
          <WorkspaceProvider
            signIn={<SignIn />}
            loading={<Loading what="your session" />}
            failed={(error, retry) => (
              <main className="login">
                <ErrorNotice error={error} retry={retry} />
              </main>
            )}
          >
            <Routes>
              <Route element={<Shell />}>
                <Route index element={<OverviewPage />} />
                <Route path="assets" element={<AssetsPage />} />
                <Route path="assets/:id" element={<AssetPage />} />
                <Route path="endpoints" element={<EndpointsPage />} />
                <Route path="technologies" element={<TechnologiesPage />} />
                <Route path="jobs" element={<JobsPage />} />
                <Route path="jobs/:id" element={<JobPage />} />
                <Route path="evidence" element={<EvidencePage />} />
                <Route path="import" element={<ImportPage />} />
                <Route path="scopes" element={<ScopesPage />} />
                <Route path="audit" element={<AuditPage />} />
                <Route path="health" element={<HealthPage />} />
                <Route path="*" element={<NotFound />} />
              </Route>
            </Routes>
          </WorkspaceProvider>
        </BrowserRouter>
      </QueryClientProvider>
    </ErrorBoundary>
  </StrictMode>,
);
