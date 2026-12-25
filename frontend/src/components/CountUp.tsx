import { useEffect, useRef } from "react";

/**
 * A number that counts up once when an analysis first appears. The final value is always the text content
 * (for screen readers, copy and tests); the moving value is only painted on top while it runs.
 */
export function CountUp({ value, animate }: { value: number; animate: boolean }) {
  const ref = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    const node = ref.current;
    if (!node || !animate || value < 10) return;
    node.classList.add("counting");
    const start = performance.now();
    let frame = 0;
    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / 900);
      const eased = 1 - Math.pow(1 - progress, 3);
      node.dataset.display = Math.round(value * eased).toLocaleString("en-US");
      if (progress < 1) frame = requestAnimationFrame(tick);
      else node.classList.remove("counting");
    };
    node.dataset.display = "0";
    frame = requestAnimationFrame(tick);
    return () => {
      cancelAnimationFrame(frame);
      node.classList.remove("counting");
    };
  }, [value, animate]);
  return (
    <span ref={ref} className="count-up">
      {value.toLocaleString("en-US")}
    </span>
  );
}
