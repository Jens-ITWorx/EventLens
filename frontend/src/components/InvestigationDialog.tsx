import { useEffect, useRef } from "react";
import { processingDetail } from "../app/processing";

export function InvestigationDialog({
  action,
  source,
  onCancel,
  onConfirm,
}: {
  action: File | "clear" | "demo";
  source: string;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  return (
    <dialog ref={ref} className="investigation-dialog" aria-labelledby="change-heading" onCancel={onCancel}>
      <p className="dialog-source">Current investigation · {source}</p>
      <h2 id="change-heading">{action === "clear" ? "Clear this investigation?" : "Replace this investigation?"}</h2>
      <p>
        {action === "clear"
          ? "The analysis, bookmarks and notes will be cleared from this session. Your original file and preferences will remain."
          : "Loading " +
            (action === "demo" ? "the demo" : action.name) +
            " will replace your current analysis, bookmarks and notes if it succeeds."}
      </p>
      {typeof action !== "string" && <p>{processingDetail}</p>}
      <footer>
        <button type="button" className="secondary-button" onClick={onCancel}>
          Cancel
        </button>
        <button type="button" className="primary-button" onClick={onConfirm}>
          {action === "clear" ? "Clear investigation" : "Replace investigation"}
        </button>
      </footer>
    </dialog>
  );
}
