import * as React from "react";
import * as ReactDOM from "react-dom";
export const infoTipStyles = {
  wrap: "_wrap_15quk_1",
  icon: "_icon_15quk_9",
  tooltip: "_tooltip_15quk_35",
};
export interface InfoTipProps {
  label: string;
  description: React.ReactNode;
  accessibleLabel?: string;
  /** Element the tooltip is positioned against (defaults to the "i" button) */
  anchor?: React.RefObject<HTMLElement | null>;
  expanded?: boolean;
  onActivate?: () => void;
  onInteractionChange?: (active: boolean) => void;
}
export function InfoTip({
  label,
  description,
  accessibleLabel,
  anchor,
  expanded,
  onActivate,
  onInteractionChange,
}: InfoTipProps) {
  const s = React.useId();
  const o = React.useRef(null);
  const g = anchor ?? o;
  const l = React.useRef(null);
  const [h, B] = React.useState(false);
  const [f, d] = React.useState(false);
  const [I, E] = React.useState(false);
  const w = h || f || !!expanded;
  const v = w && !expanded && !I;
  React.useEffect(() => {
    onInteractionChange?.(w);
  }, [w, onInteractionChange]);
  React.useLayoutEffect(() => {
    if (!v) {
      return;
    }
    function Q() {
      const m = g.current;
      const p = l.current;
      const G = m?.closest(".kpi, .kc, .manager-kpi, .kp > .card");
      if (!m || !G || !p) {
        return;
      }
      const S = m.getBoundingClientRect();
      const x = G.getBoundingClientRect();
      const { width, height } = p.getBoundingClientRect();
      const z = 8;
      const J = 10;
      const T = x.top - height - z >= J ? x.top - height - z : x.bottom + z;
      const P = Math.max(
        J,
        Math.min(S.right - width, window.innerWidth - width - J),
      );
      p.style.top = T + "px";
      p.style.left = P + "px";
      p.style.visibility =
        T < 0 || T + height > window.innerHeight ? "hidden" : "visible";
    }
    Q();
    window.addEventListener("resize", Q);
    window.addEventListener("scroll", Q, true);
    return () => {
      window.removeEventListener("resize", Q);
      window.removeEventListener("scroll", Q, true);
    };
  }, [g, description, v]);
  React.useEffect(() => {
    if (!v) {
      return;
    }
    const Q = (m) => {
      if (m.key === "Escape") {
        E(true);
      }
    };
    document.addEventListener("keydown", Q);
    return () => document.removeEventListener("keydown", Q);
  }, [v]);
  return (
    <>
      <span className={infoTipStyles.wrap}>
        <button
          className={infoTipStyles.icon}
          ref={g}
          type="button"
          aria-label={accessibleLabel ?? "About " + label}
          aria-describedby={v ? s : undefined}
          aria-expanded={expanded}
          aria-haspopup={onActivate ? "dialog" : undefined}
          onMouseEnter={() => {
            B(true);
            E(false);
          }}
          onMouseLeave={() => B(false)}
          onFocus={() => {
            d(true);
            E(false);
          }}
          onBlur={() => d(false)}
          onClick={(Q) => {
            Q.stopPropagation();
            if (onActivate) {
              onActivate();
            } else {
              E(false);
            }
          }}
          onKeyDown={(Q) => {
            if (Q.key === "Enter" || Q.key === " ") {
              Q.stopPropagation();
            }
          }}
        >
          i
        </button>
      </span>
      {v &&
        ReactDOM.createPortal(
          <div ref={l} id={s} role="tooltip" className={infoTipStyles.tooltip}>
            <b>{label}</b>
            <div>{description}</div>
          </div>,
          document.body,
        )}
    </>
  );
}
export function InfoHint({
  text,
  label: A,
}: {
  text: React.ReactNode;
  label: string | number;
}) {
  return <InfoTip label={String(A)} description={text} />;
}
