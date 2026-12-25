import { useEffect, useRef } from "react";
import type { RefObject } from "react";

const STEPS: Record<string, number> = { ArrowDown: 1, ArrowUp: -1, Home: -Infinity, End: Infinity };

/**
 * Arrow keys, Home and End move the selection through a virtual list. The focus follows once the new row is
 * in the DOM, unless the reader has moved on to another control in the meantime.
 */
export function useListKeys(
  listRef: RefObject<HTMLElement | null>,
  items: { id: string }[],
  selectedId: string | null | undefined,
  onMove?: (delta: number) => void,
) {
  const target = useRef<string | null>(null);
  useEffect(() => {
    const list = listRef.current;
    if (!list || !target.current || target.current !== selectedId) return;
    const row = list.querySelector<HTMLElement>('[aria-current="true"]');
    if (!row) return;
    target.current = null;
    const active = document.activeElement;
    if (!active || active === document.body || list.contains(active)) row.focus({ preventScroll: true });
  });
  // The list itself is not a control, its rows are; it only hears the keys that bubble up from them.
  useEffect(() => {
    const list = listRef.current;
    if (!list || !onMove) return;
    const onKeyDown = (event: KeyboardEvent) => {
      const step = STEPS[event.key];
      if (!step || event.ctrlKey || event.altKey || event.metaKey || event.shiftKey) return;
      event.preventDefault();
      const index = items.findIndex((item) => item.id === selectedId);
      const next = items[Math.min(items.length - 1, Math.max(0, index + step))];
      if (!next || next.id === selectedId) return;
      target.current = next.id;
      onMove(step);
    };
    list.addEventListener("keydown", onKeyDown);
    return () => list.removeEventListener("keydown", onKeyDown);
  });
}
