import type * as React from "react";
export interface PageProps {
  title: React.ReactNode;
  /** Buttons/filters shown on the right of the page heading */
  actions?: React.ReactNode;
  children?: React.ReactNode;
}
export function Page({ title, actions, children }: PageProps) {
  return (
    <>
      <div className="analyst-page-head">
        <h1>{title}</h1>
        {actions}
      </div>
      {children}
    </>
  );
}
export interface EmptyMessageProps {
  title: React.ReactNode;
  children?: React.ReactNode;
  /** Render inside a card */
  card?: boolean;
}
export function EmptyMessage({ title, children, card }: EmptyMessageProps) {
  return (
    <div className={card ? "em card" : "em"}>
      <b>{title}</b>
      {children}
    </div>
  );
}
