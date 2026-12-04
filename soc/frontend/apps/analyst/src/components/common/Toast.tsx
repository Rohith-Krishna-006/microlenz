import { useAppStore } from "@/store/appStore";

export function Toast() {
  const t = useAppStore((A) => A.toast);
  return (
    <div
      id="ts"
      style={{
        display: t ? "block" : "none",
      }}
    >
      {t}
    </div>
  );
}
