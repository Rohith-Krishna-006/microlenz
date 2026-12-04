export function isHttpUrl(t) {
  if (!t) {
    return false;
  }
  try {
    const A = new URL(t);
    return A.protocol === "https:" || A.protocol === "http:";
  } catch {
    return false;
  }
}
