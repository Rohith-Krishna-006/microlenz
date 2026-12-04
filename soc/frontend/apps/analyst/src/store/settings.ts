/** User preferences, persisted in localStorage (index.html reads the same key before React starts to avoid a flash). */
export interface Settings {
  theme: "light" | "dark";
  size: "small" | "normal" | "large";
  /** Show the unread count on the bell */
  badge: boolean;
  /** Play a tone when a new incident arrives */
  sound: boolean;
  tone: "chime" | "beep" | "soft";
  /** Volume 0–100 */
  vol: number;
}

export const SETTINGS_STORAGE_KEY = "mlz-settings";

export const DEFAULT_SETTINGS: Settings = {
  theme: "light",
  size: "normal",
  badge: true,
  sound: true,
  tone: "chime",
  vol: 70,
};

export function loadSettings(): Settings {
  try {
    return {
      ...DEFAULT_SETTINGS,
      ...JSON.parse(localStorage.getItem(SETTINGS_STORAGE_KEY) || "{}"),
    };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export function saveSettings(settings: Settings): void {
  try {
    localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
  } catch {
    /* storage unavailable (private mode): preferences last for this session only */
  }
}
