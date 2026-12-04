import * as React from "react";
import { useAppStore } from "@/store/appStore";
export function useApplySettings() {
  const { theme, size, badge } = useAppStore((r) => r.settings);
  React.useEffect(() => {
    const r = document.documentElement;
    if (theme === "dark") {
      r.setAttribute("data-theme", "dark");
    } else {
      r.removeAttribute("data-theme");
    }
    if (size === "small" || size === "large") {
      r.setAttribute("data-size", size);
    } else {
      r.removeAttribute("data-size");
    }
    r.classList.toggle("no-badge", !badge);
  }, [theme, size, badge]);
}
