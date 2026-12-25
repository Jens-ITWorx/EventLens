import { flushSync } from "react-dom";

/** True when the shell's Motion switch is on (it already follows the OS reduced-motion preference by default). */
export function motionOn(): boolean {
  if (typeof document === "undefined") return false;
  return document.querySelector<HTMLElement>(".event-app-shell")?.dataset.motion === "on";
}

const revealedAt = new WeakMap<object, number>();
/**
 * A build-up plays once per loaded analysis, not every time a view remounts. A second call within the same
 * moment (React's development double render) gets the same answer.
 */
export function firstReveal(key: object): boolean {
  const now = performance.now();
  const seen = revealedAt.get(key);
  if (seen === undefined) {
    revealedAt.set(key, now);
    return motionOn();
  }
  return now - seen < 80 && motionOn();
}

type TransitionDocument = Document & {
  startViewTransition?: (update: () => void) => { finished: Promise<void> };
};

/** Runs a DOM-changing update inside a view transition when motion is on and the browser supports it. */
export function withViewTransition(update: () => void, enabled: boolean, cleanup?: () => void): void {
  const doc = document as TransitionDocument;
  if (!enabled || !doc.startViewTransition || document.visibilityState !== "visible") {
    update();
    cleanup?.();
    return;
  }
  const transition = doc.startViewTransition(() => flushSync(update));
  void transition.finished.finally(() => cleanup?.());
}
