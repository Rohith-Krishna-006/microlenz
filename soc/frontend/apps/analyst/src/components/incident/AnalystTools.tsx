import * as React from "react";
import { PROTECTED_FIELDS } from "@/data/mock/incidents";
import { CURRENT_ANALYST } from "@/domain/constants";
import { css } from "@/lib/css";
import { formatClock } from "@/lib/time";
import { addAnalystNote, toggleUnmask } from "@/services/actions/incidents";
import { askAi } from "@/services/actions/askAi";
import { useAppStore } from "@/store/appStore";
export function AnalystNotes({ a: t }) {
  const [A, e] = React.useState("");
  const r = useAppStore((a) => a.showToast);
  const n = t.o === CURRENT_ANALYST && !t.auto;
  const i = () => {
    const a = addAnalystNote(t.id, A);
    if (a.toast) {
      r(a.toast);
    }
    if (a.ok) {
      e("");
    }
  };
  return (
    <div className="sec">
      <h4>Analyst Notes</h4>
      {t.notes.length ? (
        t.notes.map((a, s) => (
          <div className="ev" key={s}>
            <span className="mu">
              {formatClock(a.t)} · {a.by}
            </span>
            <br />
            <span style={css("white-space:pre-wrap")}>{a.text}</span>
          </div>
        ))
      ) : (
        <div className="mu">No notes recorded yet.</div>
      )}
      <textarea
        id="an"
        disabled={!n}
        placeholder="Findings, observations, context, handover notes or decision justification…"
        value={A}
        onChange={(a) => e(a.target.value)}
        style={css(
          "width:100%;min-height:70px;background:var(--input-bg);border:1px solid var(--border);border-radius:8px;padding:8px 10px;margin-top:8px;color:var(--heading)",
        )}
      />
      <div className="row" style={css("margin-top:6px")}>
        <button className="btn g s" disabled={!n} onClick={i}>
          Save note
        </button>
        {n ? null : (
          <span className="mu" style={css("font-size:12px")}>
            {t.auto
              ? "Auto-closed incidents are read-only"
              : "Claim this incident to add notes"}
          </span>
        )}
      </div>
    </div>
  );
}
export const AI_SUGGESTED_QUESTIONS = [
  "Why was this verdict assigned?",
  "What evidence supports this assessment?",
  "Are there similar incidents?",
  "What should I investigate next?",
];
export function AskAiPanel({ a: t }) {
  const A = useAppStore((a) => a.aiOutage);
  const [e, r] = React.useState("");
  const n = React.useRef(null);
  React.useEffect(() => {
    if (n.current) {
      n.current.scrollTop = 100000;
    }
  }, [t.chat.length]);
  const i = (a) => {
    if (a.trim()) {
      askAi(t.id, a);
      r("");
    }
  };
  return (
    <div className="sec">
      <h4>Ask AI</h4>
      <div className="chat" ref={n}>
        {t.chat.length ? (
          t.chat.map((a, s) =>
            a.me ? (
              <div className="me" key={s}>
                <span>{a.text}</span>
              </div>
            ) : (
              <div className="ai" key={s}>
                {a.parts.map((o, g) =>
                  o.k === "br" ? (
                    <br key={g} />
                  ) : o.k === "b" ? (
                    <b key={g}>{o.s}</b>
                  ) : o.k === "mu" ? (
                    <span className="mu" key={g}>
                      {o.s}
                    </span>
                  ) : (
                    <span key={g}>{o.s}</span>
                  ),
                )}
              </div>
            ),
          )
        ) : (
          <span className="mu">
            Answers use only this incident’s evidence and say so when it is
            insufficient.
          </span>
        )}
      </div>
      <div className="row" style={css("margin:8px 0")}>
        {AI_SUGGESTED_QUESTIONS.map((a) => (
          <button className="ch" disabled={A} onClick={() => i(a)} key={a}>
            {a}
          </button>
        ))}
      </div>
      <div className="row">
        <input
          id="aq"
          style={css(
            "flex:1;background:var(--input-bg);border:1px solid var(--border);border-radius:8px;padding:7px 10px;color:var(--heading)",
          )}
          placeholder="Ask about this incident…"
          disabled={A}
          value={e}
          onChange={(a) => r(a.target.value)}
          onKeyDown={(a) => a.key === "Enter" && i(e)}
        />
        <button className="btn" disabled={A} onClick={() => i(e)}>
          Send
        </button>
      </div>
    </div>
  );
}
export function ProtectedFields({ a, buttonStyle }) {
  const e = PROTECTED_FIELDS[a.id] || [];
  return (
    <>
      {a.um ? (
        <div
          className="card"
          style={css(
            buttonStyle === "deep" ? "margin-top:10px" : "margin-top:8px",
          )}
        >
          <b>Unmasked data</b>{" "}
          <span className="mu" style={css("font-size:12px")}>
            (viewing is recorded in the audit trail)
          </span>
          {e.length ? (
            e.map((r) => (
              <div style={css("margin-top:4px")} key={r[0]}>
                <span className="mu">{r[0]}:</span> {r[2]}
              </div>
            ))
          ) : (
            <div className="mu">
              No masked fields are recorded for this incident.
            </div>
          )}
        </div>
      ) : null}
      <button
        className="btn g s"
        style={css(
          buttonStyle === "deep" ? "margin-top:10px" : "margin-top:6px",
        )}
        onClick={() => toggleUnmask(a.id)}
      >
        {a.um ? "Hide" : "Show"} unmasked data
      </button>
    </>
  );
}
