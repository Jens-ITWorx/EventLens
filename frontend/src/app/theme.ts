import type { Theme } from "./model";

const BAR_COLOURS = { light: "#ffffff", dark: "#161e21" } as const;
const DARK_SYSTEM = "(prefers-color-scheme: dark)";

/** Put the colours on the page; `system` follows the device. */
export function applyTheme(theme: Theme): void {
  const resolved = theme === "system" ? (window.matchMedia?.(DARK_SYSTEM).matches ? "dark" : "light") : theme;
  document.documentElement.dataset.theme = resolved;
  document.querySelector('meta[name="theme-color"]')?.setAttribute("content", BAR_COLOURS[resolved]);
}

/** Apply the choice now and, for `system`, again whenever the device changes. */
export function followTheme(theme: Theme): () => void {
  applyTheme(theme);
  if (theme !== "system") return () => {};
  const media = window.matchMedia(DARK_SYSTEM);
  const change = () => applyTheme("system");
  media.addEventListener("change", change);
  return () => media.removeEventListener("change", change);
}
