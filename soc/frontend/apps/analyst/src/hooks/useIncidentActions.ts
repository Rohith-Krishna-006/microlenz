import { claimIncident } from "@/services/actions/incidents";
import { useAppStore } from "@/store/appStore";

export function useIncidentActions() {
  const t = useAppStore((r) => r.showToast);
  const A = useAppStore((r) => r.openIncident);
  return {
    claim: (r) => {
      const n = claimIncident(r);
      if (n.toast) {
        t(n.toast);
      }
    },
    openIncident: A,
  };
}
