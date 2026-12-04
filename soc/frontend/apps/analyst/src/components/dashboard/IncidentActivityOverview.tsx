import * as React from "react";
import { overviewStyles } from "@/components/dashboard/overviewStyles";
import { effectiveVerdict, isActiveInMyQueue } from "@/domain/incidents";
import { useIncidents } from "@/hooks/useWorkspace";
import { REDUCED_MOTION_QUERY, subscribeReducedMotion } from "@/lib/motion";
import {
  formatHourMinute,
  halfHourSlot,
  overviewFeed,
  subscribeOverview,
  syncOverviewFromApi,
} from "@/services/overviewFeed";
export const MINUTE_MS = 60000;
export const BASE_OVERVIEW_COUNTS = {
  TP: 24,
  NR: 13,
};
export function countValidatedIncidents(t) {
  const A = {
    ...BASE_OVERVIEW_COUNTS,
  };
  for (const e of t) {
    const r = new Set(
      e.h
        .filter((n) => n.who !== "System")
        .map((n) => n.verdictAtAction ?? effectiveVerdict(e)),
    );
    if (r.has("TP")) {
      A.TP++;
    }
    if (r.has("NR")) {
      A.NR++;
    }
  }
  return A;
}
export function liveQueueUpdates(t) {
  return t
    .filter(
      (A) => isActiveInMyQueue(A) && !A.auto && effectiveVerdict(A) !== "FP",
    )
    .sort(
      (A, e) => (e.assignedAt ?? e.receivedAt) - (A.assignedAt ?? A.receivedAt),
    );
}
export function LiveUpdateTicker({ updates, live }) {
  const e = React.useSyncExternalStore(
    subscribeReducedMotion,
    () => window.matchMedia(REDUCED_MOTION_QUERY).matches,
    () => true,
  );
  const [r, n] = React.useState(0);
  const [i, a] = React.useState(0);
  const s = updates[r].id + " added to your queue";
  const o = live && !e && i < s.length;
  React.useEffect(() => {
    if (!live || e) {
      return;
    }
    const g = window.setTimeout(
      () => {
        if (o) {
          a(i + 1);
        } else {
          a(0);
          n((r + 1) % updates.length);
        }
      },
      o ? 27 : 2400,
    );
    return () => window.clearTimeout(g);
  }, [r, live, e, o, updates.length, i]);
  return (
    <div className={overviewStyles.readout}>
      <span
        className={overviewStyles.srOnly}
        aria-live={live ? "polite" : "off"}
      >
        {s}
      </span>
      <span aria-hidden="true">
        {o ? s.slice(0, i) : s}
        {o && <span className={overviewStyles.cursor} />}
      </span>
    </div>
  );
}
export function overviewSentences(t) {
  if (t.lines?.length) return t.lines;
  return [
    t.tp + " security incidents validated as True Positive.",
    t.fp
      ? t.fp +
        (t.fp === 1 ? " incident" : " incidents") +
        " closed as False Positive."
      : "No False Positives recorded.",
    t.nw
      ? t.nw === 1
        ? "1 new incident has been detected and is awaiting first assessment."
        : t.nw +
          " new incidents have been detected and are awaiting first assessment."
      : "No new incidents detected since the last update.",
    t.pend + " security incidents pending further assessment.",
  ];
}
export function TypewriterSummary({ lines, run }) {
  const e = React.useSyncExternalStore(
    subscribeReducedMotion,
    () => window.matchMedia(REDUCED_MOTION_QUERY).matches,
    () => true,
  );
  const r = lines.map((o) => o.split(" "));
  const [n, i] = React.useState(0);
  const [a, s] = React.useState(0);
  const o = !run || e;
  React.useEffect(() => {
    if (o || n >= r.length) {
      return;
    }
    const g = setTimeout(
      () => {
        if (a < r[n].length) {
          s(a + 1);
        } else {
          i(n + 1);
          s(0);
        }
      },
      a < r[n].length ? 140 : 450,
    );
    return () => clearTimeout(g);
  }, [n, a, o, r.length]);
  return (
    <>
      <span className={overviewStyles.srOnly} aria-live="polite">
        {n >= r.length || o ? lines.join(" ") : ""}
      </span>
      <ul className={overviewStyles.summary + " mzo-lines"} aria-hidden="true">
        {r.map((g, l) =>
          o || l < n ? (
            <li key={l}>{emphasiseLeadingNumber(g.join(" "))}</li>
          ) : l === n ? (
            <li key={l}>
              {emphasiseLeadingNumber(g.slice(0, a).join(" "))}
              <span className={overviewStyles.cursor} />
            </li>
          ) : null,
        )}
      </ul>
    </>
  );
}
export function emphasiseLeadingNumber(t) {
  const A = /^(\d+)(.*)$/.exec(t);
  if (A) {
    return [<strong key="n">{A[1]}</strong>, A[2]];
  } else {
    return t;
  }
}
export function IncidentActivityOverview() {
  overviewFeed.init();
  const t = React.useId();
  const A = React.useId();
  const r = useIncidents();
  const [n, i] = React.useState(true);
  const [a, s] = React.useState(true);
  const [l, h] = React.useState([]);
  const [B, f] = React.useState(() => overviewFeed.snap);
  React.useEffect(() => {
    void syncOverviewFromApi();
    return subscribeOverview(() => f(overviewFeed.snap));
  }, []);
  React.useEffect(() => {
    if (!n) {
      return;
    }
    const v = setInterval(() => {
      const Q = halfHourSlot(Date.now());
      if (Q > overviewFeed.auto) {
        overviewFeed.auto = Q;
        overviewFeed.next(false);
        f(overviewFeed.snap);
      }
    }, 15000);
    return () => clearInterval(v);
  }, [n]);
  const d = n ? liveQueueUpdates(r) : l;
  const I = d.map((v) => v.id + ":" + (v.assignedAt ?? v.receivedAt)).join("|");
  const E = () => {
    if (n) {
      h(d);
    }
    i(!n);
  };
  const w = () => {
    overviewFeed.next(true);
    f(overviewFeed.snap);
  };
  const Q = overviewFeed.auto + 1800000;
  return (
    <section className={overviewStyles.card} aria-labelledby={t}>
      <div className={overviewStyles.header}>
        <div>
          <h2 id={t} className={overviewStyles.heading}>
            Incident activity overview
          </h2>
          <p className="mzo-meta">
            Whole SOC team, all shifts · last 24 hours ·{" "}
            {B.manual ? "refreshed " : "updated "}
            {formatHourMinute(B.at)} · next update {formatHourMinute(Q)}
          </p>
        </div>
        <div className={overviewStyles.actions}>
          <button
            type="button"
            className={overviewStyles.live}
            aria-pressed={n}
            onClick={E}
            title={
              n ? "Pause the 30-minute updates" : "Resume the 30-minute updates"
            }
          >
            <span className={overviewStyles.dot} aria-hidden="true" />{" "}
            {n ? "LIVE" : "PAUSED"}
          </button>
          <button
            type="button"
            className={overviewStyles.toggle}
            aria-label="Refresh incident activity"
            title="Refresh incident activity"
            onClick={w}
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M20 4v5h-5M20 9a8 8 0 1 0 .1 5" />
            </svg>
          </button>
          <button
            type="button"
            className={overviewStyles.toggle}
            aria-expanded={a}
            aria-controls={A}
            aria-label={
              a ? "Collapse incident overview" : "Expand incident overview"
            }
            onClick={() => s(!a)}
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d={a ? "m6 15 6-6 6 6" : "m6 9 6 6 6-6"} />
            </svg>
          </button>
        </div>
      </div>
      <div id={A} hidden={!a}>
        <TypewriterSummary lines={overviewSentences(B)} run={a} key={B.v} />
        <h3 className={overviewStyles.updateHeading}>Live incident updates</h3>
        <div className={overviewStyles.feed}>
          <span
            className={overviewStyles.dot}
            data-live={n}
            aria-hidden="true"
          />
          {d.length ? (
            <LiveUpdateTicker updates={d} live={n} key={I} />
          ) : (
            <div className={overviewStyles.readout}>
              {n ? "Watching for new incidents" : "Live updates paused"}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
