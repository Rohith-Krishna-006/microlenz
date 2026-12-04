import * as React from "react";
import { ProtectedFields } from "@/components/incident/AnalystTools";
import { buildInvestigation } from "@/domain/investigation";
import { useIncidents } from "@/hooks/useWorkspace";
import { css } from "@/lib/css";
import { formatClock } from "@/lib/time";
import { useAppStore } from "@/store/appStore";
export const DEEP_TABS = [
  ["tl", "Timeline"],
  ["ev", "Evidence tiers"],
  ["hi", "Historical correlation"],
  ["as", "Assessment"],
];
export function EvidenceTier({ title, cls, items, empty }) {
  return (
    <>
      <div className="tier">
        {title} <span className="mu">({items.length})</span>
      </div>
      {items.length ? (
        items.map((n) => (
          <div className={"ev " + cls} key={n.id}>
            <b>{n.obs}</b>
            <div className="xm">
              <b>Source:</b> {n.src} · <b>ID:</b>{" "}
              <span className="id">{n.id}</span> · <b>Time:</b> {n.ts}
              {n.ent ? (
                <>
                  {" "}
                  · <b>Entities:</b> {n.ent}
                </>
              ) : null}
            </div>
            <div className="xm">
              <b>Significance:</b> {n.sig}
            </div>
            <div className="xm">
              <b>Conclusion:</b> {n.concl}
            </div>
          </div>
        ))
      ) : (
        <div className="mu" style={css("font-size:12px")}>
          {empty}
        </div>
      )}
    </>
  );
}
export function DetailedInvestigation({ a: t }) {
  const A = useIncidents();
  const e = useAppStore((s) => s.deepTab);
  const r = useAppStore((s) => s.setDeepTab);
  const n = React.useMemo(() => buildInvestigation(t, A, false), [t, A]);
  const i = n.as;
  const a = [
    ["Why suspicious", i.susp],
    ["Why possibly legitimate", i.legit],
    ["Possible techniques", i.tech],
    ["Account or asset compromise", i.comp],
    ["Lateral movement", i.lat],
    ["Privilege escalation", i.priv],
    ["Data exfiltration", i.exf],
    ["Control effectiveness", i.ctl],
    ["Verdict caution", i.verdict],
  ];
  return (
    <div style={css("margin-top:12px")}>
      <div className="mu" style={css("font-size:12px")}>
        Full investigation view: timeline, evidence tiers, history and
        assessment. Advisory analysis; validate against source evidence.
      </div>
      <div className="dtabs">
        {DEEP_TABS.map(([s, o]) => (
          <button
            className={"ch " + (e === s ? "on" : "")}
            onClick={() => r(s)}
            key={s}
          >
            {o}
          </button>
        ))}
      </div>
      {e === "tl" ? (
        <>
          <div className="mu" style={css("font-size:12px;margin-bottom:6px")}>
            Built from ticket history and related incidents. Pre-detection times
            are derived from incident evidence.
          </div>
          <div className="tl">
            {n.tl.map((s, o) => (
              <div className="it" key={o}>
                <div className="ph">{s.ph}</div>
                <b>{formatClock(s.t)}</b> · {s.x}
                <div className="xm">
                  {s.s} · Ref: {s.r}
                </div>
              </div>
            ))}
          </div>
        </>
      ) : null}
      {e === "ev" ? (
        <>
          <EvidenceTier
            title="1 · Confirmed Evidence"
            cls=""
            items={n.ev.conf}
            empty="None recorded."
          />
          <EvidenceTier
            title="2 · Suspicious Indicators"
            cls="s"
            items={n.ev.sus}
            empty="None recorded."
          />
          <EvidenceTier
            title="3 · Negative Findings"
            cls="n"
            items={n.ev.neg}
            empty="No negative-finding queries are recorded. Absence in logs is not proof it never happened."
          />
          <EvidenceTier
            title="4 · Unverified Information"
            cls="u"
            items={n.ev.unv}
            empty="None recorded."
          />
        </>
      ) : null}
      {e === "hi" ? (
        n.hist.length ? (
          <>
            <div className="mu" style={css("font-size:12px;margin-bottom:6px")}>
              Only records that exist in the available data are used. Similarity
              is not proof.
            </div>
            {n.hist.map((s) => (
              <div className="hc" key={s.id}>
                <b className="id">{s.id}</b> · {s.title}
                <dl>
                  <dt>Date</dt>
                  <dd>{s.date}</dd>
                  <dt>Similarities</dt>
                  <dd>{s.sim}</dd>
                  <dt>Indicators</dt>
                  <dd>{s.ind}</dd>
                  <dt>Classification</dt>
                  <dd>{s.cls}</dd>
                  <dt>Investigation steps</dt>
                  <dd>{s.steps}</dd>
                  <dt>Findings</dt>
                  <dd>{s.find}</dd>
                  <dt>SOC actions</dt>
                  <dd>{s.act}</dd>
                  <dt>Relevance</dt>
                  <dd>{s.rel}</dd>
                  <dt>Differences</dt>
                  <dd>{s.diff}</dd>
                </dl>
              </div>
            ))}
          </>
        ) : (
          <div className="card em">
            <b>No matching historical incidents</b>No similar records exist in
            the available data. None have been invented.
          </div>
        )
      ) : null}
      {e === "as" ? (
        <>
          {a.map((s) => (
            <div
              className={
                "ev " +
                (s[0] === "Possible techniques" || s[0] === "Why suspicious"
                  ? "s"
                  : "u")
              }
              key={s[0]}
            >
              <b>{s[0]}</b>
              <div className="xm">{s[1]}</div>
            </div>
          ))}
          <div className="ev n">
            <b>Next steps</b>
            <ol style={css("margin:4px 0 0;padding-left:18px")}>
              {i.next.length ? (
                i.next.map((s, o) => <li key={o}>{s}</li>)
              ) : (
                <li>None recorded</li>
              )}
            </ol>
          </div>
        </>
      ) : null}
      <ProtectedFields a={t} buttonStyle="deep" />
    </div>
  );
}
