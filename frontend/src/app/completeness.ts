import type { ParseStats } from "../types";
import { formatInstant, zoneLabel } from "./format";
import type { TimestampDisplay } from "./model";

/** How many records the file should hold but does not, and from which period; empty when nothing is missing. */
export function missingRecordsText(parse: ParseStats, display: TimestampDisplay, files = 1): string {
  const { missing_records: missing, expected_records: expected } = parse;
  if (!missing || !expected) return "";
  const count = (value: number) => value.toLocaleString("en-US");
  const text = `${count(missing)} of ${count(expected)} records in ${files > 1 ? "these files" : "this file"} ${missing === 1 ? "is" : "are"} missing`;
  if (!parse.missing_start || !parse.missing_end) return text;
  const moment = (value: string) => `${formatInstant(Date.parse(value), display)} ${zoneLabel(display)}`;
  return parse.missing_start === parse.missing_end
    ? `${text}, written at ${moment(parse.missing_start)}`
    : `${text}, written between ${moment(parse.missing_start)} and ${moment(parse.missing_end)}`;
}
