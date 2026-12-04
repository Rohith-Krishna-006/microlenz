export function downloadFile(t, A, e) {
  const r = URL.createObjectURL(
    new Blob([A], {
      type: e,
    }),
  );
  const n = document.createElement("a");
  n.href = r;
  n.download = t;
  n.click();
  setTimeout(() => URL.revokeObjectURL(r), 1500);
}
export function printHtml(t) {
  const A = document.createElement("iframe");
  A.style.cssText = "position:fixed;width:0;height:0;border:0";
  A.srcdoc = t;
  A.onload = () => {
    A.contentWindow?.print();
    setTimeout(() => A.remove(), 4000);
  };
  document.body.appendChild(A);
}
