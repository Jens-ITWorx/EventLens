import { MAX_NOTES } from "../investigation";

/** The reader's own notes. The counter is there because the browser cuts a longer text without a word. */
export function NotesField({ notes, onChange }: { notes: string; onChange: (notes: string) => void }) {
  const full = notes.length >= MAX_NOTES;
  return (
    <label className="report-choice notes-field">
      <span>
        Notes are never part of a report. They are cleared when this investigation closes, unless you save it.
      </span>
      <textarea
        aria-label="Investigation notes"
        maxLength={MAX_NOTES}
        rows={6}
        value={notes}
        onChange={(event) => onChange(event.target.value)}
      />
      <small role={full ? "alert" : undefined} className={full ? "warning-copy" : undefined}>
        {notes.length.toLocaleString("en-US")} of {MAX_NOTES.toLocaleString("en-US")} characters
        {full ? ". The notes are full: text beyond this limit is not kept." : ""}
      </small>
    </label>
  );
}
