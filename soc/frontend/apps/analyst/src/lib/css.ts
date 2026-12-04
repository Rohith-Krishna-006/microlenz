export const styleCache = new Map();
export function css(t) {
  const A = styleCache.get(t);
  if (A) {
    return A;
  }
  const e = {};
  t.split(";").forEach((r) => {
    const n = r.indexOf(":");
    if (n < 0) {
      return;
    }
    const i = r.slice(0, n).trim();
    const a = r.slice(n + 1).trim();
    if (i) {
      e[
        i.startsWith("--")
          ? i
          : i.replace(/-([a-z])/g, (s, o) => o.toUpperCase())
      ] = a;
    }
  });
  styleCache.set(t, e);
  return e;
}
