import { InfoHint } from "@/components/common/InfoTip";
import {
  FinalizedTrendChart,
  VerdictDonutChart,
} from "@/components/dashboard/charts";
import { CURRENT_ANALYST } from "@/domain/constants";
import { USE_MOCK_DATA } from "@microlenz/config";
import {
  CHART_COLORS,
  STATS_MAX_DATE,
  STATS_MIN_DATE,
  computeClientStats,
  presetRange,
  statsClients,
  truePositiveRate,
} from "@/domain/stats";
import { useIncidents, useWorkspace } from "@/hooks/useWorkspace";
import { css } from "@/lib/css";
import { formatPercent } from "@/lib/format";
import { formatDateLong } from "@/lib/time";
import { exportStatsCsv, exportStatsPdf } from "@/services/exports";
import { useAppStore } from "@/store/appStore";
export const swatchStyle = (t) =>
  css(
    `display:inline-block;width:11px;height:11px;background:${t};border-radius:3px`,
  );
export function ClientStatistics() {
  const t = useIncidents();
  const { clock } = useWorkspace();
  const {
    statsDraft,
    statsApplied,
    statsError,
    setStatsClient,
    setStatsPreset,
    setStatsDate,
    showToast,
  } = useAppStore();
  const g = computeClientStats(t, statsApplied);
  const l = g.tot;
  const h = CHART_COLORS;
  const B = [
    [
      "Total incidents",
      l.t,
      "All incidents for the selected client and date range, including pending classifications.",
    ],
    [
      "Finalized",
      l.fin,
      "Incidents with a final True Positive or False Positive classification.",
    ],
    [
      "Pending classification",
      l.pn,
      "Incidents awaiting a final classification. They are excluded from the True Positive and False Positive counts.",
    ],
    [
      "True Positive",
      l.tp,
      "Incidents finalized as genuine threats. " +
        formatPercent(g.tpP, l.fin) +
        " of finalized incidents.",
    ],
    [
      "False Positive",
      l.fp,
      "Incidents finalized as benign. " +
        formatPercent(g.fpP, l.fin) +
        " of finalized incidents.",
    ],
  ];
  const f = g.rows.length > 1 ? [...g.rows, l] : g.rows;
  const d = (v) => {
    const Q = presetRange(v);
    return statsApplied.s === Q.s && statsApplied.e === Q.e;
  };
  const I = d(7);
  const E = d(30);
  const w = (v, Q, m) => (
    <label className="cs-f">
      <span>{v}</span>
      <input
        type="date"
        id={Q === "s" ? "cs" : "ce"}
        className={statsError ? "bad" : ""}
        min={STATS_MIN_DATE}
        max={STATS_MAX_DATE}
        value={m}
        aria-label={v}
        onChange={(p) => setStatsDate(Q, p.target.value)}
      />
    </label>
  );
  return (
    <>
      <div className="cs-head" style={css("margin-top:0")}>
        <div className="cs-title">
          <h3 style={css("margin:0")}>Client Statistics</h3>
        </div>
        <div
          className="cs-tools tb"
          role="group"
          aria-label="Client Statistics filters"
        >
          <label className="cs-f">
            <span>Client</span>
            <select
              aria-label="Client"
              value={statsApplied.c}
              onChange={(v) => setStatsClient(v.target.value)}
            >
              <option value="all">All clients</option>
              {statsClients(t.filter((x) => USE_MOCK_DATA || x.o === CURRENT_ANALYST)).map((v) => (
                <option key={v}>{v}</option>
              ))}
            </select>
          </label>
          <div className="cs-f">
            <span>Quick range</span>
            <div className="seg">
              <button
                type="button"
                className={I ? "on" : ""}
                aria-pressed={I}
                onClick={() => setStatsPreset(7)}
              >
                Last 7 Days
              </button>
              <button
                type="button"
                className={E ? "on" : ""}
                aria-pressed={E}
                onClick={() => setStatsPreset(30)}
              >
                Last 30 Days
              </button>
            </div>
          </div>
          {w("Start date", "s", statsDraft.s)}
          {w("End date", "e", statsDraft.e)}
          <div className="cs-f">
            <div className="row" style={css("gap:6px;flex-wrap:nowrap")}>
              <button
                className="btn g s"
                style={css("height:34px")}
                onClick={() => {
                  exportStatsPdf(g, clock);
                  showToast("Opening the print dialog. Choose Save as PDF");
                }}
              >
                Export PDF
              </button>
              <button
                className="btn g s"
                style={css("height:34px")}
                onClick={() => {
                  exportStatsCsv(g, clock);
                }}
              >
                Export CSV
              </button>
            </div>
          </div>
        </div>
      </div>
      {statsError ? (
        <div className="err" style={css("margin-top:8px")}>
          {statsError} Showing {formatDateLong(g.s)} to {formatDateLong(g.en)}{" "}
          until a valid range is selected.
        </div>
      ) : null}
      <div className="kp" style={css("margin-top:12px")}>
        {B.map((v) => (
          <div
            className="card"
            data-verdict={
              v[0] === "True Positive"
                ? "TP"
                : v[0] === "False Positive"
                  ? "FP"
                  : undefined
            }
            style={css("cursor:default")}
            key={v[0]}
          >
            <small>
              {v[0]}
              <InfoHint label={v[0]} text={v[2]} />
            </small>
            <div className="n">{v[1]}</div>
          </div>
        ))}
      </div>
      {l.t ? (
        <>
          <div className="analyst-chart-grid">
            <div className="card">
              <div className="chart-head">
                <div>
                  <h3>Finalized incidents over time</h3>
                </div>
              </div>
              <div className="chart-legend">
                <span>
                  <i style={swatchStyle(h.tp)} />
                  True Positive
                </span>
                <span>
                  <i style={swatchStyle(h.fp)} />
                  False Positive
                </span>
              </div>
              <FinalizedTrendChart bk={g.bk} />
            </div>
            <div className="card">
              <div className="chart-head">
                <div>
                  <h3>True Positive vs False Positive</h3>
                </div>
              </div>
              <div className="split verdict-split">
                <div className="donut-holder">
                  <VerdictDonutChart tp={l.tp} fp={l.fp} />
                </div>
                <div className="vleg">
                  <div className="vrow">
                    <span className="vchip tp">
                      <i />
                      True Positive
                    </span>
                    <span className="vn">
                      <b>{formatPercent(g.tpP, l.fin)}</b>
                      <small>
                        {l.tp} incident{l.tp === 1 ? "" : "s"}
                      </small>
                    </span>
                  </div>
                  <div className="vrow">
                    <span className="vchip fp">
                      <i />
                      False Positive
                    </span>
                    <span className="vn">
                      <b>{formatPercent(g.fpP, l.fin)}</b>
                      <small>
                        {l.fp} incident{l.fp === 1 ? "" : "s"}
                      </small>
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </>
      ) : (
        <div className="card em" style={css("margin-top:12px")}>
          <b>No incidents in this date range</b>Choose a different date range.
        </div>
      )}
      <div className="card tw" style={css("margin-top:10px")}>
        <table>
          <tbody>
            <tr>
              <th>Client</th>
              <th>Total incidents</th>
              <th>Pending</th>
              <th title="True Positive + False Positive">Finalized</th>
              <th>True Positive</th>
              <th>False Positive</th>
              <th>TP %</th>
              <th>FP %</th>
            </tr>
            {f.map((v, Q) => {
              const m = truePositiveRate(v);
              return (
                <tr
                  style={
                    g.rows.length > 1 && Q === f.length - 1
                      ? css("font-weight:700")
                      : undefined
                  }
                  key={v.c}
                >
                  <td>{v.c}</td>
                  <td>{v.t}</td>
                  <td>{v.pn}</td>
                  <td>{v.fin}</td>
                  <td>{v.tp}</td>
                  <td>{v.fp}</td>
                  <td className="mu">{formatPercent(m, v.fin)}</td>
                  <td className="mu">
                    {formatPercent(+(100 - m).toFixed(1), v.fin)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="mu" style={css("font-size:12px;margin-top:6px")}>
        True Positive and False Positive are the only final classifications.
        Percentages use finalized incidents only. Incidents still waiting for an
        analyst or SME decision are shown as Pending and are not counted as
        either.
      </div>
    </>
  );
}
