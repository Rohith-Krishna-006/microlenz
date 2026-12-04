import * as React from "react";
import { VERDICT_BADGE } from "@/domain/constants";
export const FACTOR_CATEGORY_CLASS = {
  Threat: "threat",
  Impact: "impact",
  Alternative: "alt",
  Controls: "ctl",
};
export const factorStatus = (t) =>
  /^no evidence/i.test(t)
    ? ["No evidence", "none"]
    : /^unknown/i.test(t)
      ? ["Unknown", "unk"]
      : /^possible|hypothes/i.test(t)
        ? ["Possible", "poss"]
        : ["Indicated", "ind"];
export function ExplainableAnalysis({ a: t, detail }) {
  const [e, r] = React.useState("All");
  const [n, i] = React.useState("All");
  const a = detail.ev;
  const s = [
    [
      "Why this is suspicious",
      "Threat",
      detail.as.susp,
      a.conf.map((o) => o.obs),
    ],
    ["Attack technique", "Threat", detail.as.tech, a.sus.map((o) => o.obs)],
    [
      "Alternative explanation",
      "Alternative",
      detail.as.legit,
      [...a.neg, ...a.unv].map((o) => o.obs),
    ],
    ["Account or asset compromise", "Impact", detail.as.comp, []],
    ["Lateral movement", "Impact", detail.as.lat, []],
    ["Privilege escalation", "Impact", detail.as.priv, []],
    ["Data exfiltration", "Impact", detail.as.exf, []],
    ["Control effectiveness", "Controls", detail.as.ctl, []],
  ].map(([o, g, l, h]) => ({
    t: o,
    cat: g,
    x: l || "Not assessed.",
    st: factorStatus(l || "Unknown"),
    ev: h,
  }));
  const o = s.filter(
    (g) => (e === "All" || g.cat === e) && (n === "All" || g.st[0] === n),
  );
  const g = [
    ["Confirmed", a.conf.length, "conf"],
    ["Suspicious", a.sus.length, "sus"],
    ["Negative findings", a.neg.length, "neg"],
    ["Unverified", a.unv.length, "unv"],
  ];
  return (
    <div className="mzx">
      <div className="mzx-top">
        <div className="mzx-v">
          <small>How the AI reached this verdict</small>
          <b>
            {VERDICT_BADGE[t.v]} · TP probability {Math.round((t.c || 0) * 100)}%
          </b>
          <p>{detail.as.verdict}</p>
        </div>
        <div className="mzx-sig">
          {g.map(([l, h, B]) => (
            <div className={"mzx-s " + B} key={l}>
              <b>{h}</b>
              <span>{l}</span>
            </div>
          ))}
        </div>
      </div>
      <div className="mzx-f">
        <span>Factor</span>
        {["All", "Threat", "Impact", "Alternative", "Controls"].map((l) => (
          <button
            type="button"
            className={e === l ? "on" : ""}
            onClick={() => r(l)}
            key={l}
          >
            {l}
          </button>
        ))}
        <span className="mzx-sep">Status</span>
        {["All", "Indicated", "Possible", "Unknown", "No evidence"].map((l) => (
          <button
            type="button"
            className={n === l ? "on" : ""}
            onClick={() => i(l)}
            key={l}
          >
            {l}
          </button>
        ))}
      </div>
      <div className="mzx-list">
        {o.length ? (
          o.map((l) => (
            <article className="mzx-c" key={l.t}>
              <div className="mzx-ch">
                <b>{l.t}</b>
                <span className={"mzx-cat " + FACTOR_CATEGORY_CLASS[l.cat]}>
                  {l.cat}
                </span>
                <span className={"mzx-st " + l.st[1]}>{l.st[0]}</span>
              </div>
              <p>{l.x}</p>
              {l.ev.length ? (
                <div className="mzx-ev">
                  <small>Based on</small>
                  <ul>
                    {l.ev.map((h, B) => (
                      <li key={B}>{h}</li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </article>
          ))
        ) : (
          <p className="mu">No factors match these filters.</p>
        )}
      </div>
    </div>
  );
}
