import { CURRENT_ANALYST } from "@/domain/constants";
import { Page } from "@/components/common/Page";
import { ClientStatistics } from "@/components/dashboard/ClientStatistics";
import { IncidentActivityOverview } from "@/components/dashboard/IncidentActivityOverview";

export function DashboardPage() {
  return (
    <>
      <p className="analyst-dashboard-greeting">Hello, {CURRENT_ANALYST}</p>
      <IncidentActivityOverview />
      <Page title="Dashboard">
        <ClientStatistics />
      </Page>
    </>
  );
}
