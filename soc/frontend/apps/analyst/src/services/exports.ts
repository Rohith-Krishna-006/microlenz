import { buildStatsCsv, buildStatsReportHtml } from "@/domain/statsReport";
import { downloadFile, printHtml } from "@/lib/download";
import { recordAudit } from "@/services/auditLog";

export function exportStatsPdf(t, A) {
  printHtml(buildStatsReportHtml(t, A));
  recordAudit({
    category: "Exports",
    action: "Opened PDF print dialog",
    target: "Client Statistics",
  });
}
export function exportStatsCsv(t, A) {
  const e = buildStatsCsv(t, A);
  downloadFile(e.filename, e.content, "text/csv");
  recordAudit({
    category: "Exports",
    action: "Exported CSV",
    target: "Client Statistics",
  });
}
