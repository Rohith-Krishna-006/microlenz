import { USE_MOCK_DATA } from "@microlenz/config";
import { api, endpoints, isApiConfigured } from "@microlenz/api-client";
import {
  hydrateWorkspace,
  snapshotWorkspace,
  type WorkspaceDatabase,
} from "@/services/workspaceDb";

export const QUERY_KEYS = {
  workspace: ["workspace"],
};

/**
 * Data access for the analyst workspace (used through TanStack Query).
 * Demo mode serves the in-browser data; live mode fetches from the backend
 * and falls back to an empty workspace when the API is not configured.
 */
export const workspaceApi = {
  getWorkspace: async () => {
    if (!USE_MOCK_DATA && isApiConfigured()) {
      const data = await api.get<Partial<WorkspaceDatabase>>(
        endpoints.workspace,
      );
      hydrateWorkspace(data);
    }
    return snapshotWorkspace();
  },
  /** Synchronous snapshot used as the query's initial data, so screens render immediately. */
  getWorkspaceNow: () => snapshotWorkspace(),
};

/** Live mode re-fetches the workspace every minute; demo data never goes stale. */
export const WORKSPACE_QUERY_OPTIONS = USE_MOCK_DATA
  ? { staleTime: Infinity }
  : { staleTime: 30000, refetchInterval: 60000, initialDataUpdatedAt: 0 };
