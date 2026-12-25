import type { SVGProps } from "react";

export type IconName =
  | "analysis"
  | "timeline"
  | "hunting"
  | "reports"
  | "settings"
  | "file"
  | "upload"
  | "demo"
  | "search"
  | "clock"
  | "warning"
  | "arrow-left"
  | "arrow-right"
  | "reset"
  | "info"
  | "export"
  | "check"
  | "privacy"
  | "motion"
  | "keyboard"
  | "close"
  | "copy";

type IconProps = SVGProps<SVGSVGElement> & { name: IconName; title?: string };

const ICON_PROPS = {
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.5,
  strokeLinecap: "round" as const,
  strokeLinejoin: "round" as const,
};

export function Icon({ name, title, ...props }: IconProps) {
  const content = {
    analysis: (
      <>
        <path {...ICON_PROPS} d="M4 5h16v14H4z" />
        <path {...ICON_PROPS} d="M7 15h2m3-4h2m3-3h0" />
        <circle cx="8" cy="15" r="1" fill="currentColor" />
        <circle cx="13" cy="11" r="1" fill="currentColor" />
        <circle cx="18" cy="8" r="1" fill="currentColor" />
      </>
    ),
    timeline: (
      <>
        <path {...ICON_PROPS} d="M5 5v14M12 5v14M19 5v14" />
        <circle cx="5" cy="9" r="2" fill="currentColor" />
        <circle cx="12" cy="15" r="2" fill="currentColor" />
        <circle cx="19" cy="7" r="2" fill="currentColor" />
      </>
    ),
    hunting: (
      <>
        <circle {...ICON_PROPS} cx="10.5" cy="10.5" r="5.5" />
        <path {...ICON_PROPS} d="m15 15 5 5M4 4l2 2m12 12 2 2" />
      </>
    ),
    reports: (
      <>
        <path {...ICON_PROPS} d="M6 3h8l4 4v14H6z" />
        <path {...ICON_PROPS} d="M14 3v5h5M9 12h6m-6 4h6" />
      </>
    ),
    settings: (
      <>
        <path {...ICON_PROPS} d="M5 7h14M5 12h14M5 17h14" />
        <circle {...ICON_PROPS} cx="9" cy="7" r="2" />
        <circle {...ICON_PROPS} cx="15" cy="12" r="2" />
        <circle {...ICON_PROPS} cx="11" cy="17" r="2" />
      </>
    ),
    file: (
      <>
        <path {...ICON_PROPS} d="M6 3h8l4 4v14H6z" />
        <path {...ICON_PROPS} d="M14 3v5h5" />
      </>
    ),
    upload: (
      <>
        <path {...ICON_PROPS} d="M12 16V4m0 0L8 8m4-4 4 4M5 20h14" />
      </>
    ),
    demo: (
      <>
        <path {...ICON_PROPS} d="M12 3 20 8v8l-8 5-8-5V8z" />
        <path {...ICON_PROPS} d="m10 9 5 3-5 3z" fill="currentColor" stroke="none" />
      </>
    ),
    search: (
      <>
        <circle {...ICON_PROPS} cx="10.5" cy="10.5" r="6" />
        <path {...ICON_PROPS} d="m15 15 5 5" />
      </>
    ),
    clock: (
      <>
        <circle {...ICON_PROPS} cx="12" cy="12" r="8" />
        <path {...ICON_PROPS} d="M12 7v5l3 2" />
      </>
    ),
    warning: (
      <>
        <path {...ICON_PROPS} d="M12 3 22 20H2L12 3Z" />
        <path {...ICON_PROPS} d="M12 8v5m0 3v.2" />
      </>
    ),
    motion: <path {...ICON_PROPS} d="M3 12h3l3-7 4 14 3-7h5" />,
    keyboard: (
      <>
        <rect {...ICON_PROPS} x="3" y="6" width="18" height="12" rx="2" />
        <path {...ICON_PROPS} d="M7 10h.01M11 10h.01M15 10h.01M8 14h8" />
      </>
    ),
    copy: (
      <>
        <rect {...ICON_PROPS} x="8" y="8" width="12" height="12" rx="2" />
        <path {...ICON_PROPS} d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3" />
      </>
    ),
    close: <path {...ICON_PROPS} d="m6 6 12 12M18 6 6 18" />,
    "arrow-left": <path {...ICON_PROPS} d="m14 5-7 7 7 7" />,
    "arrow-right": <path {...ICON_PROPS} d="m10 5 7 7-7 7" />,
    reset: (
      <>
        <path {...ICON_PROPS} d="M4 12a8 8 0 1 0 2-5.3" />
        <path {...ICON_PROPS} d="M4 4v4h4" />
      </>
    ),
    info: (
      <>
        <circle {...ICON_PROPS} cx="12" cy="12" r="8" />
        <path {...ICON_PROPS} d="M12 10v5m0-8v.2" />
      </>
    ),
    export: (
      <>
        <path {...ICON_PROPS} d="M12 3v12m0 0 4-4m-4 4-4-4M5 20h14" />
      </>
    ),
    check: <path {...ICON_PROPS} d="m5 12 4.2 4.2L19.5 6" />,
    privacy: (
      <>
        <path {...ICON_PROPS} d="M12 3 20 6v5c0 4.8-3.2 8.2-8 10-4.8-1.8-8-5.2-8-10V6l8-3Z" />
        <path {...ICON_PROPS} d="m8.5 12 2.2 2.2 4.8-4.8" />
      </>
    ),
  }[name];
  return (
    <svg viewBox="0 0 24 24" aria-hidden={title ? undefined : true} role={title ? "img" : undefined} {...props}>
      {title ? <title>{title}</title> : null}
      {content}
    </svg>
  );
}

/**
 * The mark is the evidence scale bent into an E: the L-shaped black and white ruler from forensic
 * photography, with the one length that reacted in ninhydrin purple.
 */
export function EventLensMark(props: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 64 64" aria-hidden="true" {...props}>
      <path className="mark-ink" d="M8 8h12v48H8zM20 8h16v12H20zM40 8h16v12H40zM20 44h16v12H20zM40 44h16v12H40z" />
      <path className="mark-accent" d="M24 26h24v12H24z" />
    </svg>
  );
}
