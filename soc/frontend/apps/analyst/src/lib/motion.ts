export const REDUCED_MOTION_QUERY = "(prefers-reduced-motion: reduce)";
export function subscribeReducedMotion(t) {
  const A = window.matchMedia(REDUCED_MOTION_QUERY);
  A.addEventListener("change", t);
  return () => A.removeEventListener("change", t);
}
