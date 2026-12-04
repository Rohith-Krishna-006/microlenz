export const escapeHtml = (t) =>
  String(t).replace(
    /[&<>"]/g,
    (A) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
      })[A],
  );
export const lowerFirst = (t) => t && t[0].toLowerCase() + t.slice(1);
export const formatPercent = (t, A) => (A ? t.toFixed(1) + "%" : "—");
