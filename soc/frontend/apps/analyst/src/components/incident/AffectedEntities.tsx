import * as React from "react";
import { AFFECTED_ENTITIES } from "@/data/mock/affectedEntities";
export function AffectedEntities({ a, tags }) {
  const e = AFFECTED_ENTITIES[a.id];
  if (e) {
    return (
      <div className="mza-grid">
        {e.map((r) => (
          <div className="mza-card" key={r.k + r.n}>
            <div className="mza-h">
              <span className="mza-k">{r.k}</span>
              <b>{r.n}</b>
            </div>
            <dl>
              {r.f.map(([n, i]) => (
                <React.Fragment key={n}>
                  <dt>{n}</dt>
                  <dd>{i}</dd>
                </React.Fragment>
              ))}
            </dl>
          </div>
        ))}
      </div>
    );
  } else if (tags.length) {
    return (
      <div className="mza-grid">
        <div className="mza-card">
          <dl>
            {tags.map((r, n) => {
              const i = r.split(": ");
              return (
                <React.Fragment key={n}>
                  <dt>{i.length > 1 ? i[0] : "Entity"}</dt>
                  <dd>{i.length > 1 ? i.slice(1).join(": ") : r}</dd>
                </React.Fragment>
              );
            })}
          </dl>
        </div>
      </div>
    );
  } else {
    return <p className="mu">No affected accounts or assets recorded.</p>;
  }
}
