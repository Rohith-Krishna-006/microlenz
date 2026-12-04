import { USE_MOCK_DATA, config } from "@microlenz/config";
import { api, isApiConfigured } from "@microlenz/api-client";
import { getAccessToken } from "@microlenz/auth";
import { useAppStore } from "@/store/appStore";

export const isLive = () => !USE_MOCK_DATA && isApiConfigured();

const refreshers = new Set<() => void>();
/** Called after the backend changes (own action or a live event) so the workspace re-fetches. */
export function onBackendChange(fn: () => void): () => void {
  refreshers.add(fn);
  return () => {
    refreshers.delete(fn);
  };
}
const changed = () => refreshers.forEach((fn) => fn());

/** Send an analyst action to the backend; the workspace re-fetches afterwards. */
export async function pushIncidentAction(path: string, body?: unknown): Promise<void> {
  if (!isLive()) return;
  try {
    await api.post(path, body);
  } catch (error) {
    // The screen already applied the change; the backend refused it, so say why (the refetch below restores the real state).
    console.warn("[backend] action failed", path, error);
    useAppStore.getState().showToast("Not saved: " + ((error as Error)?.message || "the server rejected the change"));
  } finally {
    changed();
  }
}

/** Live events (new incidents from Rapid7, verdicts, overview updates) over SSE, read with fetch so the bearer token is sent. */
export function startLiveStream(onEvent: (kind: string, data: any) => void): () => void {
  if (!isLive()) return () => {};
  const ctrl = new AbortController();
  (async () => {
    for (let attempt = 0; !ctrl.signal.aborted; attempt++) {
      try {
        const token = await getAccessToken();
        const res = await fetch(config.apiBaseUrl + "/live/stream", {
          headers: { Accept: "text/event-stream", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
          signal: ctrl.signal,
        });
        if (!res.ok || !res.body) throw new Error(`stream ${res.status}`);
        attempt = 0;
        const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
        let buf = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += value;
          let i;
          while ((i = buf.indexOf("\n\n")) >= 0) {
            const chunk = buf.slice(0, i);
            buf = buf.slice(i + 2);
            const data = chunk.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).join("");
            if (!data) continue;
            try {
              const msg = JSON.parse(data);
              onEvent(msg.kind, msg.data);
              changed();
            } catch {
              /* keep-alive or partial */
            }
          }
        }
      } catch {
        if (ctrl.signal.aborted) return;
      }
      await new Promise((r) => setTimeout(r, Math.min(30000, 1000 * 2 ** attempt)));
    }
  })();
  return () => ctrl.abort();
}
