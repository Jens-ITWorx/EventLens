import { isInvestigationFile } from "../investigation";

export const MAX_FILES = 8;
export const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;

type Upload = Pick<File, "name" | "size">;

/** Why these files cannot be analyzed, or an empty string. */
export function uploadProblem(files: readonly Upload[]): string {
  if (files.some(isInvestigationFile))
    return files.length === 1 ? "" : "Open a saved investigation on its own, without other files.";
  const wrong = files.find((file) => !file.name.toLowerCase().endsWith(".evtx"));
  if (!files.length || (wrong && files.length === 1)) return "Choose a Windows .evtx file.";
  if (wrong) return `${wrong.name} is not a Windows .evtx file.`;
  if (files.length > MAX_FILES) return `Choose up to ${MAX_FILES} .evtx files at once.`;
  if (files.reduce((sum, file) => sum + file.size, 0) > MAX_UPLOAD_BYTES)
    return files.length === 1
      ? "EVTX file exceeds the 50 MiB limit."
      : "Together these files exceed the 50 MiB limit. Open fewer files at once.";
  return "";
}

export function uploadLabel(files: readonly Upload[]): string {
  return files.length === 1 ? files[0].name : `${files.length} files (${files.map((file) => file.name).join(", ")})`;
}
