import { unmaskText } from "@/domain/investigation";
import { commit, getIncident } from "@/services/workspaceDb";

export const boldPart = (t) => ({
  k: "b",
  s: t,
});
export const textPart = (t) => ({
  k: "t",
  s: t,
});
export const NOT_ENOUGH_EVIDENCE = "RAG204 · Not enough evidence.";
export function askAi(t, A) {
  const e = A.trim();
  if (!e) {
    return;
  }
  const r = getIncident(t);
  const n = e.toLowerCase();
  let i;
  const a = r.ev.filter((o) => o[0] !== "?");
  const s = r.ev.filter((o) => o[0] === "?");
  if (/why|verdict/.test(n)) {
    i = [boldPart("Facts:"), textPart(" " + r.why)];
    if (r.hyp) {
      i.push(
        {
          k: "br",
        },
        boldPart("Potential threat scenario (unconfirmed):"),
        textPart(" " + r.hyp),
      );
    }
  } else if (/evidence|support/.test(n)) {
    i = [boldPart("Facts:"), textPart(" " + a.join("; "))];
    if (s.length) {
      i.push(
        {
          k: "br",
        },
        boldPart("Unverified:"),
        textPart(" " + s.map((o) => o.slice(1)).join("; ")),
      );
    }
  } else if (/similar|before|attack/.test(n)) {
    i =
      r.sim && !/^none/i.test(r.sim)
        ? [
            boldPart("Facts:"),
            textPart(" " + r.sim),
            {
              k: "br",
            },
            {
              k: "mu",
              s: "Source: case history",
            },
          ]
        : [
            boldPart(NOT_ENOUGH_EVIDENCE),
            textPart(" No similar incidents were found for this incident."),
          ];
  } else if (/next|investigate|do/.test(n)) {
    i = r.steps.length
      ? [
          boldPart("Suggested next steps (recommendations only):"),
          {
            k: "br",
          },
          ...r.steps.flatMap((o, g) =>
            g
              ? [
                  {
                    k: "br",
                  },
                  textPart(g + 1 + ". " + o),
                ]
              : [textPart(g + 1 + ". " + o)],
          ),
        ]
      : [
          boldPart(NOT_ENOUGH_EVIDENCE),
          textPart(" No recommended steps are recorded for this incident."),
        ];
  } else {
    i = [
      boldPart(NOT_ENOUGH_EVIDENCE),
      textPart(
        " I searched twice and found too few matching records for this incident. Try rephrasing or use a suggested question.",
      ),
    ];
  }
  if (r.um) {
    i = i.map((o) =>
      o.k === "br"
        ? o
        : {
            ...o,
            s: unmaskText(r, o.s),
          },
    );
  }
  r.chat.push(
    {
      me: true,
      text: e,
    },
    {
      me: false,
      parts: i,
    },
  );
  commit({
    category: "Incidents",
    action: "Requested AI assistance",
    target: t,
  });
}
