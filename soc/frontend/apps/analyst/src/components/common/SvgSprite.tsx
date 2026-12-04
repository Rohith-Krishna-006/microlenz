import svgSprite from "@/assets/sprite.svg?raw";

export const SVG_SPRITE = svgSprite;
export function SvgSprite() {
  return (
    <div
      style={{
        display: "contents",
      }}
      aria-hidden="true"
      dangerouslySetInnerHTML={{
        __html: SVG_SPRITE,
      }}
    />
  );
}
