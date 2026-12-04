import { create } from "zustand";
import {
  DEFAULT_STATS_FILTER,
  presetRange,
  validateStatsRange,
} from "@/domain/stats";
import { playTone } from "@/lib/audio";
import { recordAudit } from "@/services/auditLog";
import {
  DEFAULT_SETTINGS,
  loadSettings,
  saveSettings,
  type Settings,
} from "@/store/settings";

/** Date-range filter used by Client Statistics: s = start, e = end (YYYY-MM-DD), c = client. */
export interface StatsFilter {
  s: string;
  e: string;
  c: string;
}

/** Which modal is open, e.g. { kind: "transfer", id: "INC-1042" }. */
export interface ModalState {
  kind: string;
  id?: string;
  index?: number;
  esc?: string;
  decide?: boolean | string;
  [key: string]: unknown;
}

export interface AppState {
  // Layout
  sidebarCollapsed: boolean;
  toggleSidebar: () => void;

  // Queue search and filters (shared by the header search and My Queue)
  q: string;
  ver: string;
  st: string;
  siem: string;
  setQuery: (q: string) => void;
  setVerdictFilter: (verdict: string) => void;
  setStatusFilter: (status: string) => void;
  setSiem: (siem: string) => void;
  clearFilters: () => void;

  // Incident windows (at most two open, for side-by-side comparison)
  openIncidentIds: string[];
  openIncident: (id: string) => void;
  closeIncident: (id?: string) => void;
  deepTab: string;
  setDeepTab: (tab: string) => void;

  // Modals and toasts
  modal: ModalState | null;
  openModal: (modal: ModalState) => void;
  closeModal: () => void;
  toast: string | null;
  showToast: (message: string) => void;

  // Session and service state
  aiOutage: boolean;
  setAiOutage: (outage: boolean) => void;
  sessionExpired: boolean;
  sessionSignedOut: boolean;
  setSessionExpired: (expired: boolean, signedOut?: boolean) => void;

  // Client Statistics filters
  statsDraft: StatsFilter;
  statsApplied: StatsFilter;
  statsError: string;
  setStatsClient: (client: string) => void;
  setStatsPreset: (days: number) => void;
  setStatsDate: (field: "s" | "e", value: string) => void;

  // To-do panel
  todoMin: boolean;
  todoCollapsed: Record<string, boolean>;
  toggleTodoPanel: () => void;
  toggleTodoItem: (key: string) => void;

  // User preferences
  settings: Settings;
  updateSettings: (patch: Partial<Settings>) => void;
  resetSettings: () => void;
}

const SIGNED_OUT_KEY = "mlz-analyst-signed-out";
const TOAST_DURATION_MS = 2600;

export let toastTimer: ReturnType<typeof setTimeout> | undefined;

export const useAppStore = create<AppState>()((set, get) => {
  /** Validates a draft date range; applies it only when it is valid. */
  const applyStatsDraft = (draft: StatsFilter): Partial<AppState> => {
    const error = validateStatsRange(draft);
    if (error) return { statsDraft: draft, statsError: error };
    return {
      statsDraft: draft,
      statsError: "",
      statsApplied: { ...draft, c: get().statsApplied.c },
    };
  };

  return {
    sidebarCollapsed: false,
    toggleSidebar: () =>
      set((s) => ({ sidebarCollapsed: !s.sidebarCollapsed })),

    q: "",
    ver: "",
    st: "",
    siem: "all",
    setQuery: (q) => set({ q }),
    setVerdictFilter: (ver) => set({ ver }),
    setStatusFilter: (st) => set({ st }),
    setSiem: (siem) => set({ siem }),
    clearFilters: () => set({ q: "", ver: "", st: "" }),

    openIncidentIds: [],
    openIncident: (id) => {
      const open = get().openIncidentIds;
      if (open.includes(id)) return;
      recordAudit({
        category: "Incidents",
        action: "Opened incident",
        target: id,
      });
      // Keep the first window and replace the second, so at most two are open.
      set({ openIncidentIds: [...open.slice(0, 1), id] });
    },
    closeIncident: (id) =>
      set((s) => ({
        openIncidentIds: id ? s.openIncidentIds.filter((x) => x !== id) : [],
      })),
    deepTab: "tl",
    setDeepTab: (deepTab) => set({ deepTab }),

    modal: null,
    openModal: (modal) => set({ modal }),
    closeModal: () => set({ modal: null }),
    toast: null,
    showToast: (message) => {
      set({ toast: message });
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => set({ toast: null }), TOAST_DURATION_MS);
    },

    aiOutage: false,
    setAiOutage: (aiOutage) => set({ aiOutage }),
    sessionExpired: sessionStorage.getItem(SIGNED_OUT_KEY) === "1",
    sessionSignedOut: sessionStorage.getItem(SIGNED_OUT_KEY) === "1",
    setSessionExpired: (expired, signedOut = false) => {
      if (signedOut) sessionStorage.setItem(SIGNED_OUT_KEY, "1");
      else if (!expired) sessionStorage.removeItem(SIGNED_OUT_KEY);
      if (signedOut) {
        recordAudit({
          category: "Workspace",
          action: "Signed out",
          target: "Workspace",
        });
      }
      if (!expired && get().sessionExpired) {
        recordAudit({
          category: "Workspace",
          action: "Returned to workspace",
          target: "Workspace",
        });
      }
      set({ sessionExpired: expired, sessionSignedOut: expired && signedOut });
    },

    statsDraft: { ...DEFAULT_STATS_FILTER },
    statsApplied: { ...DEFAULT_STATS_FILTER },
    statsError: "",
    setStatsClient: (client) =>
      set((s) => ({
        statsDraft: { ...s.statsDraft, c: client },
        statsApplied: { ...s.statsApplied, c: client },
      })),
    setStatsPreset: (days) => {
      const range = presetRange(days);
      set(applyStatsDraft({ ...get().statsDraft, s: range.s, e: range.e }));
    },
    setStatsDate: (field, value) =>
      set(applyStatsDraft({ ...get().statsDraft, [field]: value })),

    todoMin: false,
    todoCollapsed: {},
    toggleTodoPanel: () => set((s) => ({ todoMin: !s.todoMin })),
    toggleTodoItem: (key) =>
      set((s) => ({
        todoCollapsed: { ...s.todoCollapsed, [key]: !s.todoCollapsed[key] },
      })),

    settings: loadSettings(),
    updateSettings: (patch) =>
      set((s) => {
        const settings = { ...s.settings, ...patch };
        saveSettings(settings);
        recordAudit({
          category: "Settings",
          action: "Updated preferences",
          target: "Workspace settings",
        });
        return { settings };
      }),
    resetSettings: () => {
      const settings = { ...DEFAULT_SETTINGS };
      saveSettings(settings);
      recordAudit({
        category: "Settings",
        action: "Reset preferences",
        target: "Workspace settings",
      });
      set({ settings });
    },
  };
});

/** Plays the configured incident tone when sound is enabled in Settings. */
export function playIncidentSound(): void {
  const { sound, tone, vol } = useAppStore.getState().settings;
  if (sound) playTone(tone, vol);
}
