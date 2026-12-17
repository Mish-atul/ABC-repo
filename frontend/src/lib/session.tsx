import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, useContext, useEffect, useMemo, useState } from "react";
import { ApiError, get, type Organisation, type Session, setCsrf, setSignedOutHandler } from "./api";

type Workspace = {
  session: Session;
  can: (permission: string) => boolean;
  organisations: Organisation[];
  org: Organisation;
  selectOrg: (id: string) => void;
  /** Prefix for every workspace-scoped API path. */
  base: string;
};

const Context = createContext<Workspace | null>(null);
const STORAGE_KEY = "kav.workspace";

export function useWorkspace(): Workspace {
  const value = useContext(Context);
  if (!value) throw new Error("useWorkspace needs a signed-in session");
  return value;
}

export function WorkspaceProvider(props: {
  children: ReactNode;
  signIn: ReactNode;
  loading: ReactNode;
  failed: (error: Error, retry: () => void) => ReactNode;
}) {
  const client = useQueryClient();
  const [orgId, setOrgId] = useState(() => localStorage.getItem(STORAGE_KEY) ?? "");
  const session = useQuery({
    queryKey: ["session"],
    queryFn: async () => {
      try {
        const value = await get<Session>("/auth/session");
        setCsrf(value.csrf_token);
        return value;
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) return null;
        throw error;
      }
    },
    staleTime: Infinity,
  });
  const organisations = useQuery({
    queryKey: ["organisations"],
    queryFn: () => get<Organisation[]>("/organisations"),
    enabled: Boolean(session.data),
    staleTime: Infinity,
  });

  useEffect(() => {
    setSignedOutHandler(() => {
      // Drop cached records too, so the next person at this browser cannot see them.
      client.removeQueries({ predicate: (q) => q.queryKey[0] !== "session" });
      client.setQueryData(["session"], null);
    });
  }, [client]);

  const value = useMemo(() => {
    const list = organisations.data ?? [];
    const org = list.find((o) => o.id === orgId) ?? list[0];
    if (!session.data || !org) return null;
    const { permissions } = session.data;
    return {
      session: session.data,
      can: (permission: string) => permissions.includes(permission),
      organisations: list,
      org,
      selectOrg: (id: string) => {
        localStorage.setItem(STORAGE_KEY, id);
        setOrgId(id);
      },
      base: `/organisations/${org.id}`,
    };
  }, [session.data, organisations.data, orgId]);

  const error = session.error ?? organisations.error;
  if (error) return props.failed(error, () => void (session.error ? session.refetch() : organisations.refetch()));
  if (session.isPending || (session.data && organisations.isPending)) return props.loading;
  if (!session.data) return props.signIn;
  if (!value) return props.failed(new Error("Your account has no workspace. Ask an administrator for access."), () => {});
  return <Context value={value}>{props.children}</Context>;
}
