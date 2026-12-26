import { useEffect, useRef, useState } from "react";
import type { EventItem } from "../types";
import { WORKSPACES, type Workspace, type HuntingState } from "../app/model";
import { WORKSPACE_LABELS } from "./shell";
import "./commands.css";

function fields(event: EventItem): Record<string, string> {
  return {
    Record: event.id,
    Time: event.timestamp ?? "Unknown",
    Computer: event.computer ?? "Unknown",
    Provider: event.provider,
    "Event ID": String(event.event_id ?? "—"),
    Level: event.level,
    Outcome: event.outcome ?? "—",
    Summary: event.summary,
    ...Object.fromEntries(Object.entries(event.fields ?? {}).map(([name, value]) => ["Field · " + name, value])),
  };
}
function Compare({ items }: { items: EventItem[] }) {
  const [first, setFirst] = useState(0);
  const [second, setSecond] = useState(1);
  const [diff, setDiff] = useState(false);
  const a = fields(items[first]),
    b = fields(items[second]);
  const keys = Array.from(new Set([...Object.keys(a), ...Object.keys(b)]));
  const picker = (label: string, value: number, set: (n: number) => void, other: number) => (
    <label>
      {label}
      <select value={value} onChange={(e) => set(Number(e.target.value))}>
        {items.map((item, i) => (
          <option key={item.id} value={i} disabled={i === other}>
            {item.event_id} · {item.summary} · {item.id}
          </option>
        ))}
      </select>
    </label>
  );
  return (
    <>
      <div className="compare-pickers">
        {picker("First record", first, setFirst, second)}
        {picker("Second record", second, setSecond, first)}
      </div>
      <label>
        <input type="checkbox" checked={diff} onChange={(e) => setDiff(e.target.checked)} /> Only differences
      </label>
      <table>
        <thead>
          <tr>
            <th>Property</th>
            <th>First</th>
            <th>Second</th>
          </tr>
        </thead>
        <tbody>
          {keys
            .filter((k) => !diff || a[k] !== b[k])
            .map((k) => (
              <tr key={k} className={a[k] !== b[k] ? "diff" : ""}>
                <th scope="row">{k}</th>
                <td>{a[k] ?? "—"}</td>
                <td>{b[k] ?? "—"}</td>
              </tr>
            ))}
        </tbody>
      </table>
    </>
  );
}

type Command = { label: string; run: () => void };
export function Commands({
  onClose,
  onNavigate,
  onOpen,
  onHunt,
  onClear,
  onSave,
  bookmarks,
}: {
  onClose: () => void;
  onNavigate: (w: Workspace) => void;
  onOpen: () => void;
  onHunt: (query: Partial<HuntingState>) => void;
  onClear?: () => void;
  onSave: () => void;
  bookmarks: EventItem[];
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, setQuery] = useState("");
  const [compare, setCompare] = useState(false);
  useEffect(() => {
    const node = dialog.current;
    if (!node) return;
    node.showModal();
    node.querySelector("input")?.focus();
    return () => node.close();
  }, []);
  const commands: Command[] = [
    { label: "Open Windows event log or saved investigation", run: onOpen },
    ...WORKSPACES.map((w) => ({ label: "Go to " + WORKSPACE_LABELS[w], run: () => onNavigate(w) })),
  ];
  if (onClear)
    commands.push(
      { label: "Find audit failures", run: () => onHunt({ outcome: "failure" }) },
      { label: "Find critical events", run: () => onHunt({ level: "critical" }) },
      { label: "Find linked evidence", run: () => onHunt({ incidentOnly: true }) },
      { label: "Show bookmarks (" + bookmarks.length + ")", run: () => onHunt({ bookmarkedOnly: true }) },
      { label: "Save investigation", run: onSave },
      { label: "Clear investigation", run: onClear },
    );
  const matches = commands.filter((c) => c.label.toLowerCase().includes(query.trim().toLowerCase()));
  return (
    <dialog
      ref={dialog}
      className={"investigation-dialog commands" + (compare ? " comparing" : "")}
      aria-labelledby="commands-title"
      onCancel={onClose}
    >
      <header>
        <h2 id="commands-title">{compare ? "Compare bookmarks" : "Quick actions"}</h2>
        <button className="quiet-button" type="button" onClick={onClose}>
          Close
        </button>
      </header>
      {compare ? (
        <Compare items={bookmarks} />
      ) : (
        <>
          <input
            type="search"
            aria-label="Search actions"
            placeholder="Find an action…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown")
                dialog.current?.querySelector<HTMLButtonElement>(".commands-list button")?.focus();
            }}
          />
          <div className="commands-list">
            {matches.map((item) => (
              <button
                key={item.label}
                type="button"
                onClick={() => {
                  onClose();
                  item.run();
                }}
              >
                {item.label}
              </button>
            ))}
            {onClear && "compare bookmarks".includes(query.trim().toLowerCase()) && (
              <button type="button" disabled={bookmarks.length < 2} onClick={() => setCompare(true)}>
                Compare bookmarks{bookmarks.length < 2 ? " · Bookmark two records to compare" : ""}
              </button>
            )}
            {matches.length === 0 && !("compare bookmarks".includes(query.trim().toLowerCase()) && onClear) && (
              <p>No matching actions.</p>
            )}
          </div>
        </>
      )}
    </dialog>
  );
}
