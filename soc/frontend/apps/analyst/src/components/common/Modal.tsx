import type * as React from "react";
export interface ModalProps {
  open: boolean;
  wide?: boolean;
  onBackdrop: () => void;
  children?: React.ReactNode;
}
export function Modal({ open, wide, onBackdrop, children }: ModalProps) {
  return (
    <div
      id="md"
      className={open ? "o" : ""}
      onClick={(n) => n.target === n.currentTarget && onBackdrop()}
    >
      <div
        id="mb"
        style={
          wide
            ? {
                width: "min(980px,100%)",
              }
            : undefined
        }
      >
        {children}
      </div>
    </div>
  );
}
export function ErrorMessage({
  title,
  msg,
}: {
  title?: React.ReactNode;
  msg: React.ReactNode;
}) {
  return (
    <div className="err">
      {title ? (
        <>
          <b>{title}</b>
          <br />
        </>
      ) : null}
      {msg}
    </div>
  );
}
