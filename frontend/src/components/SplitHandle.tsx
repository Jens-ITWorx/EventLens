import { useState } from "react";
import "./split.css";

export function SplitHandle() {
  const [width, setWidth] = useState(60);
  function resize(button: HTMLButtonElement, percent: number) {
    const value = Math.min(65, Math.max(38, Math.round(percent)));
    button.parentElement?.style.setProperty("--list-width", value + "%");
    setWidth(value);
  }
  return (
    <button
      type="button"
      className="split-handle"
      aria-label="Resize evidence list"
      title="Drag or use arrow keys to resize. Double-click to reset."
      onPointerDown={(e) => e.currentTarget.setPointerCapture(e.pointerId)}
      onPointerMove={(e) => {
        const button = e.currentTarget;
        if (!button.hasPointerCapture(e.pointerId)) return;
        const box = button.parentElement?.getBoundingClientRect();
        if (box?.width) resize(button, (100 * (e.clientX - box.left)) / box.width);
      }}
      onDoubleClick={(e) => resize(e.currentTarget, 60)}
      onKeyDown={(e) => {
        if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
          e.preventDefault();
          resize(e.currentTarget, width + (e.key === "ArrowLeft" ? -2 : 2));
        } else if (e.key === "Home" || e.key === "End") {
          e.preventDefault();
          resize(e.currentTarget, e.key === "Home" ? 38 : 65);
        }
      }}
      onClick={(e) => {
        if (e.detail === 0) resize(e.currentTarget, 60);
      }}
    >
      <span className="sr-only" aria-live="polite">
        {width}% for list. Use arrow keys to resize.
      </span>
    </button>
  );
}
