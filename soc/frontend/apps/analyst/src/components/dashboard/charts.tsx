import { ReactECharts } from "@microlenz/charts";
import { CHART_COLORS } from "@/domain/stats";
export const { tp: TP_COLOR, fp: FP_COLOR } = CHART_COLORS;
export const numberFormat = new Intl.NumberFormat("en-GB");
export const CHART_TOOLTIP = {
  backgroundColor: "#0a1a40",
  borderColor: "rgba(140,175,255,.4)",
  borderWidth: 1,
  padding: [8, 12],
  textStyle: {
    color: "#fff",
    fontFamily: "Inter",
    fontSize: 13,
  },
  extraCssText: "border-radius:10px;box-shadow:0 10px 30px rgba(0,0,0,.45)",
};
export const legendDot = (t) =>
  '<span style="display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:7px;background:' +
  t +
  '"></span>';
export function FinalizedTrendChart({ bk }) {
  const A = {
    color: "#5b6f8e",
    fontSize: 12,
    fontFamily: "Inter",
  };
  const e = [4, 4, 0, 0];
  const r = {
    backgroundColor: "transparent",
    animationDuration: 500,
    animationDurationUpdate: 250,
    grid: {
      left: 40,
      right: 10,
      top: 12,
      bottom: 28,
    },
    tooltip: {
      ...CHART_TOOLTIP,
      trigger: "axis",
      appendToBody: true,
      confine: true,
      axisPointer: {
        type: "shadow",
        shadowStyle: {
          color: "rgba(120,170,255,.08)",
        },
      },
      formatter: (n) => {
        const i = (Array.isArray(n) ? n[0] : n)?.dataIndex;
        const a = i == null ? undefined : bk[i];
        if (a) {
          return (
            "<b>" +
            a.l +
            "</b><br>" +
            legendDot(FP_COLOR) +
            "False Positive: <b>" +
            numberFormat.format(a.fp) +
            "</b><br>" +
            legendDot(TP_COLOR) +
            "True Positive: <b>" +
            numberFormat.format(a.tp) +
            '</b><br><span style="color:#8fa6d6">Total finalized: ' +
            numberFormat.format(a.fp + a.tp) +
            "</span>"
          );
        } else {
          return "";
        }
      },
    },
    xAxis: {
      type: "category",
      data: bk.map((n) => n.sl),
      axisTick: {
        show: false,
      },
      axisLine: {
        lineStyle: {
          color: "rgba(18,52,102,.25)",
        },
      },
      axisLabel: {
        ...A,
        interval: (n) =>
          n === bk.length - 1 ||
          n % (bk.length > 24 ? 3 : bk.length > 12 ? 2 : 1) === 0,
        hideOverlap: true,
      },
    },
    yAxis: {
      type: "value",
      minInterval: 1,
      axisLabel: A,
      splitLine: {
        lineStyle: {
          color: "rgba(18,52,102,.09)",
        },
      },
    },
    series: [
      {
        name: "False Positive",
        type: "bar",
        stack: "finalized",
        barMaxWidth: 34,
        data: bk.map((n) => ({
          value: n.fp,
          itemStyle: {
            color: FP_COLOR,
            borderRadius: n.tp ? 0 : e,
          },
        })),
      },
      {
        name: "True Positive",
        type: "bar",
        stack: "finalized",
        barMaxWidth: 34,
        data: bk.map((n) => n.tp),
        itemStyle: {
          color: TP_COLOR,
          borderRadius: e,
        },
      },
    ],
  };
  return (
    <ReactECharts
      option={r}
      notMerge={true}
      opts={{
        renderer: "canvas",
      }}
      style={{
        width: "100%",
        height: 220,
      }}
    />
  );
}
export function VerdictDonutChart({ tp, fp }) {
  const e = tp + fp;
  const r = {
    backgroundColor: "transparent",
    animationDuration: 600,
    tooltip: {
      ...CHART_TOOLTIP,
      trigger: "item",
      appendToBody: true,
      confine: true,
      formatter: (n) => {
        const i = Array.isArray(n) ? n[0] : n;
        return (
          legendDot(i.name === "True Positive" ? TP_COLOR : FP_COLOR) +
          "<b>" +
          i.name +
          "</b><br>" +
          numberFormat.format(i.value) +
          " incidents, " +
          (i.percent ?? 0).toFixed(1) +
          "% of finalized"
        );
      },
    },
    series: [
      {
        type: "pie",
        radius: ["56%", "82%"],
        center: ["50%", "50%"],
        selectedMode: "single",
        selectedOffset: 12,
        startAngle: 90,
        stillShowZeroSum: false,
        label: {
          show: false,
        },
        labelLine: {
          show: false,
        },
        cursor: "pointer",
        itemStyle: {
          borderColor: "#fff",
          borderWidth: 3,
          borderRadius: 4,
        },
        emphasis: {
          scaleSize: 5,
        },
        select: {
          itemStyle: {
            shadowBlur: 18,
            shadowColor: "rgba(0,0,0,.5)",
          },
        },
        data: [
          {
            value: fp,
            name: "False Positive",
            itemStyle: {
              color: FP_COLOR,
            },
          },
          {
            value: tp,
            name: "True Positive",
            itemStyle: {
              color: TP_COLOR,
            },
          },
        ],
      },
    ],
  };
  return (
    <div className="analyst-verdict-chart">
      <ReactECharts
        option={r}
        notMerge={true}
        opts={{
          renderer: "canvas",
        }}
        style={{
          width: "100%",
          height: 230,
        }}
      />
      <div className="analyst-verdict-center">
        <b>{numberFormat.format(e)}</b>
        <span>finalized</span>
      </div>
    </div>
  );
}
