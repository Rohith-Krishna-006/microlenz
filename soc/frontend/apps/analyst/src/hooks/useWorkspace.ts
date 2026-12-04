import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { onBackendChange, startLiveStream } from "@/services/backendSync";
import { syncOverviewFromApi } from "@/services/overviewFeed";
import { playIncidentSound } from "@/store/appStore";
import { CURRENT_ANALYST } from "@/domain/constants";
import {
  QUERY_KEYS,
  WORKSPACE_QUERY_OPTIONS,
  workspaceApi,
} from "@/services/workspaceApi";

/** The whole analyst workspace: incidents, reports, SIRs, attachments. */
let liveStarted = false;

/** Live mode: re-fetch the workspace after actions and on live events (new Rapid7 incidents, verdicts, overview). */
function useLiveBackend() {
  const qc = useQueryClient();
  React.useEffect(() => {
    const off = onBackendChange(() => void qc.invalidateQueries({ queryKey: QUERY_KEYS.workspace }));
    if (liveStarted) return off;
    liveStarted = true;
    const stop = startLiveStream((kind, data) => {
      if (kind.startsWith("overview")) void syncOverviewFromApi();
      // New incident from Rapid7 assigned to me by the round-robin queue: play the alert sound
      // (respects the Sound on/off, tone and volume chosen in Settings).
      if (kind === "incident.created" && data?.owner === CURRENT_ANALYST) playIncidentSound();
    });
    return () => {
      off();
      stop();
      liveStarted = false;
    };
  }, [qc]);
}

export function useWorkspace() {
  useLiveBackend();
  const { data } = useQuery({
    queryKey: QUERY_KEYS.workspace,
    queryFn: workspaceApi.getWorkspace,
    initialData: workspaceApi.getWorkspaceNow,
    ...WORKSPACE_QUERY_OPTIONS,
  });
  return data;
}

export function useIncidents() {
  return useWorkspace().incidents;
}
