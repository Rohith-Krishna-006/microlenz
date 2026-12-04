import type { Settings } from "@/store/settings";
import * as React from "react";
import { playTone } from "@/lib/audio";
import { playIncidentSound, useAppStore } from "@/store/appStore";
export const DISPLAY_SIZES = [
  ["small", "Small"],
  ["normal", "Default"],
  ["large", "Large"],
];
export const INCIDENT_TONES = [
  ["chime", "Chime"],
  ["beep", "Beep"],
  ["soft", "Soft"],
];
export function SettingsPanel({ open, onClose, buttonRef }) {
  const r = useAppStore((s) => s.settings);
  const n = useAppStore((s) => s.updateSettings);
  const i = useAppStore((s) => s.resetSettings);
  const a = React.useRef(null);
  React.useEffect(() => {
    if (!open) {
      return;
    }
    const s = (g) => {
      const l = g.target;
      if (
        a.current &&
        !a.current.contains(l) &&
        (!buttonRef.current || !buttonRef.current.contains(l))
      ) {
        onClose();
      }
    };
    const o = (g) => {
      if (g.key === "Escape") {
        onClose();
        buttonRef.current?.focus();
      }
    };
    document.addEventListener("click", s, true);
    document.addEventListener("keydown", o);
    return () => {
      document.removeEventListener("click", s, true);
      document.removeEventListener("keydown", o);
    };
  }, [open, onClose, buttonRef]);
  return (
    <div
      className="spanel"
      id="settingsPanel"
      role="dialog"
      aria-label="Settings"
      hidden={!open}
      ref={a}
      onClick={(s) => s.stopPropagation()}
    >
      <div className="sp-head">
        <b>Settings</b>
      </div>
      <div className="sp-sec">Appearance</div>
      <label className="sp-row">
        <span className="sp-t">
          <b>Dark mode</b>
        </span>
        <span className="sw">
          <input
            type="checkbox"
            id="setTheme"
            role="switch"
            checked={r.theme === "dark"}
            onChange={(s) =>
              n({
                theme: s.target.checked ? "dark" : "light",
              })
            }
          />
          <i />
        </span>
      </label>
      <div className="sp-row sp-col">
        <span className="sp-t">
          <b>Display size</b>
        </span>
        <div
          className="seg"
          id="setSize"
          role="group"
          aria-label="Display size"
        >
          {DISPLAY_SIZES.map(([s, o]) => (
            <button
              type="button"
              className={r.size === s ? "on" : ""}
              onClick={() =>
                n({
                  size: s as Settings["size"],
                })
              }
              key={s}
            >
              {o}
            </button>
          ))}
        </div>
      </div>
      <div className="sp-sec">Notifications</div>
      <label className="sp-row">
        <span className="sp-t">
          <b>Notification count</b>
        </span>
        <span className="sw">
          <input
            type="checkbox"
            id="setBadge"
            role="switch"
            checked={r.badge}
            onChange={(s) =>
              n({
                badge: s.target.checked,
              })
            }
          />
          <i />
        </span>
      </label>
      <label className="sp-row">
        <span className="sp-t">
          <b>Incident sound</b>
          <small>Play a tone when a new incident arrives</small>
        </span>
        <span className="sw">
          <input
            type="checkbox"
            id="setSound"
            role="switch"
            checked={r.sound}
            onChange={(s) => {
              n({
                sound: s.target.checked,
              });
              if (s.target.checked) {
                setTimeout(playIncidentSound, 0);
              }
            }}
          />
          <i />
        </span>
      </label>
      <div className={"sp-row sp-col" + (r.sound ? "" : " off")} id="soundOpts">
        <span className="sp-t">
          <b>Tone and volume</b>
        </span>
        <div
          className="seg"
          id="setTone"
          role="group"
          aria-label="Incident tone"
        >
          {INCIDENT_TONES.map(([s, o]) => (
            <button
              type="button"
              className={r.tone === s ? "on" : ""}
              onClick={() => {
                n({
                  tone: s as Settings["tone"],
                });
                playTone(s, r.vol);
              }}
              key={s}
            >
              {o}
            </button>
          ))}
        </div>
        <div className="sp-vol">
          <input
            type="range"
            id="setVol"
            min={0}
            max={100}
            step={5}
            aria-label="Incident volume"
            value={r.vol}
            onChange={(s) =>
              n({
                vol: +s.target.value,
              })
            }
            onMouseUp={(s) => playTone(r.tone, +s.currentTarget.value)}
            onKeyUp={(s) => playTone(r.tone, +s.currentTarget.value)}
            onTouchEnd={(s) => playTone(r.tone, +s.currentTarget.value)}
          />
          <button
            type="button"
            className="sp-play"
            id="spTest"
            aria-label="Play sound"
            title="Play sound"
            onClick={() => playTone(r.tone, r.vol)}
          >
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="currentColor"
              aria-hidden="true"
            >
              <path d="M7 4.5v15a1 1 0 0 0 1.53.85l12-7.5a1 1 0 0 0 0-1.7l-12-7.5A1 1 0 0 0 7 4.5z" />
            </svg>
          </button>
        </div>
      </div>
      <div className="sp-foot">
        <button type="button" className="btn" id="spReset" onClick={i}>
          Reset to defaults
        </button>
      </div>
    </div>
  );
}
