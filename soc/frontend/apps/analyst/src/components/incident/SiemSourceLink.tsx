import rapid7Logo from "@/assets/rapid7-logo.png";
import sentinelLogo from "@/assets/sentinel-logo.png";
import { Icon } from "@/components/common/Icon";
import { incidentStyles } from "@/components/incident/incidentStyles";
import { isHttpUrl } from "@/lib/url";
export const SIEM_LOGO_RAPID7 = rapid7Logo;
export const SIEM_LOGO_SENTINEL = sentinelLogo;
export function SiemSourceLink({ a: t, compact = false }) {
  const e =
    t.siemId === "rapid7"
      ? "Rapid7 InsightIDR"
      : t.siemId === "sentinel"
        ? "Microsoft Sentinel"
        : t.siemName;
  if (!e || !isHttpUrl(t.siemUrl)) {
    if (compact) {
      return null;
    } else {
      return <span className="mu">Incident source unavailable</span>;
    }
  }
  const r =
    t.siemId === "rapid7"
      ? SIEM_LOGO_RAPID7
      : t.siemId === "sentinel"
        ? SIEM_LOGO_SENTINEL
        : null;
  return (
    <a
      className={compact ? incidentStyles.siemCompact : incidentStyles.siemCard}
      href={t.siemUrl}
      target="_blank"
      rel="noopener noreferrer"
      title={"Open " + t.id + " in " + e}
      aria-label={"Open " + t.id + " in " + e}
    >
      <span className={incidentStyles.siemLogo}>
        {r ? <img src={r} alt="" draggable={false} /> : <Icon name="arrow" />}
      </span>
      {!compact && (
        <>
          <span>
            <strong>Open in {e}</strong>
            <small>Incident source</small>
          </span>
          <Icon name="arrow" size={14} />
        </>
      )}
    </a>
  );
}
