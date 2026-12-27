import type { Analysis, Campaign, EventItem } from "./types";

export type RedactionSummary = {
  hosts: number;
  identities: number;
  emails: number;
  ips: number;
  paths: number;
  domains: number;
  sources: number;
  secrets: number;
  total: number;
  /** Field keys whose non-empty values were exported unchanged in at least one event. */
  untouchedFieldKeys: string[];
  untouchedFieldCount: number;
  /** Field keys of which a part was masked while other text was exported unchanged. */
  partlyMaskedFieldKeys: string[];
  partlyMaskedFieldCount: number;
  /** Number of distinct pseudonyms per category, e.g. 3 hosts → [REDACTED_HOST_1..3]. */
  distinct: Record<RedactionCategory, number>;
};
export type RedactionResult = { analysis: Analysis; summary: RedactionSummary };
export type RedactionCategory = "hosts" | "identities" | "emails" | "ips" | "paths" | "domains" | "sources" | "secrets";

/** `value` decides the pseudonym: a short host name shares the one of its full name. */
type KnownValue = { value: string; category: RedactionCategory };

const LABELS: Record<RedactionCategory, string> = {
  hosts: "HOST",
  identities: "IDENTITY",
  emails: "EMAIL",
  ips: "IP",
  paths: "PATH",
  domains: "DOMAIN",
  sources: "SOURCE",
  secrets: "SECRET",
};
export const MAX_UNTOUCHED_KEYS = 50;

const TILE_NOUNS: Record<RedactionCategory, [string, string]> = {
  hosts: ["host", "hosts"],
  identities: ["identity", "identities"],
  emails: ["email address", "email addresses"],
  ips: ["IP address", "IP addresses"],
  paths: ["path", "paths"],
  domains: ["domain", "domains"],
  sources: ["source name", "source names"],
  secrets: ["password or key", "passwords or keys"],
};

export type RedactionTile = { category: RedactionCategory | "total"; count: number; label: string; detail: string };

/**
 * The preview counts what a reader recognises: distinct values that were masked ("1 host"), with how often
 * they were replaced as detail ("19 replacements"). Occurrence counts alone read as "19 hosts" for one computer.
 */
export function redactionTiles(summary: RedactionSummary): RedactionTile[] {
  const plural = (count: number, [one, many]: [string, string]) => (count === 1 ? one : many);
  return [
    { category: "total", count: summary.total, label: "replacements in total", detail: "" },
    ...(Object.keys(TILE_NOUNS) as RedactionCategory[]).map((category) => {
      const count = summary.distinct[category] ?? 0;
      const occurrences = summary[category];
      return {
        category,
        count,
        label: plural(count, TILE_NOUNS[category]),
        detail: `${occurrences.toLocaleString("en-US")} ${occurrences === 1 ? "replacement" : "replacements"}`,
      };
    }),
  ];
}

const EMAIL_RE = /(?<![\p{L}\p{N}])[\p{L}\p{N}._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/giu;
/** Not after a drive letter. A capitalised account may be a full name: ACME\Jan Peeters. */
const DOMAIN_IDENTITY_RE =
  /(?<![\p{L}\p{N}_]|(?<![\p{L}\p{N}])[A-Za-z]:)[\p{L}\p{N}][\p{L}\p{N}._-]+\\(?:\p{Lu}\p{Ll}+(?: \p{Lu}\p{Ll}+){1,2}|[\p{L}\p{N}._-]+\$?)(?![\p{L}\p{N}_])/gu;
/** Task names glue a SID to other text, so only a lower-case one needs a word boundary. */
const SID_RE = /(?<![A-Za-z])s-1(?:-\d+){2,}|S-1(?:-\d+){2,}/g;
/** A name in a directory or a certificate: CN=Jan Peeters,OU=Sales,DC=corp. */
const DISTINGUISHED_NAME_RE =
  /\b(?:CN|OU|DC|UID)=[^,;=\r\n"\\]+(?:,\s*(?:CN|OU|DC|UID|O|L|ST|S|C|E)=[^,;=\r\n"\\]+)*/gi;
const MACHINE_ACCOUNT_RE = /\b[A-Za-z0-9][A-Za-z0-9_.-]{1,}\$(?![\w])/g;
const MAC_RE = /(?<![0-9A-F:-])[0-9A-F]{2}([:-])(?:[0-9A-F]{2}\1){4}[0-9A-F]{2}(?![0-9A-F:-])/gi;
const IPV4_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/g;
const IPV4_MAPPED_IPV6_RE = /(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,8}(?:\d{1,3}\.){3}\d{1,3}(?![\w:])/gi;
const IPV6_RE =
  /(?:(?<![\w:])|(?<=(?<![\w:])\w*[G-Zg-z_]\w*:))(?:[0-9A-Fa-f]{0,4}:){2,8}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])/g;

// --- paths ---
// A path ends at a file extension when it has one. Otherwise nothing marks its end, because folder
// names contain spaces, and neither does the dot in "Report 2.0 Smith.docx": the rest of the sentence is masked with it rather than half of a name exported.
const SEGMENT = String.raw`(?:(?![A-Za-z]:[\\/])[^\\/:*?"<>|\r\n])`;
const PATH_REST = String.raw`(?:${SEGMENT}+[\\/])*(?:${SEGMENT}*?\.(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{1,5}(?=$|[\s,;:!?)\]]|["'])|${SEGMENT}*)`;
const PATH_ROOTS = [
  String.raw`(?:file:\/{2,3}|\\\\[?.]\\)?[A-Za-z]:[\\/](?=[^\s\\/])`,
  String.raw`\\(?:Device|SystemRoot|\?\?)\\`,
  String.raw`\\\\[?.]\\`,
  String.raw`(?:\\\\|file:\/\/)[^\s\\/:*?"<>|]+[\\/]`,
];
const UNQUOTED_PATH_RE = new RegExp(String.raw`(?<![\p{L}\p{N}_\\])(?:${PATH_ROOTS.join("|")})${PATH_REST}`, "giu");
const UNC_HOST_RE = /(?<![\p{L}\p{N}_\\])\\\\[\p{L}\p{N}][\p{L}\p{N}._-]*/gu;
const HOME_PATH_RE = /(?<![\w.:/])\/(?:home|Users)\/[^\s"'<>|;,)]+/g;
const QUOTED_PATH_RE = /(["'])(?=((?:[A-Za-z]:[\\/]|\\|file:\/\/)))([\s\S]*?)\1/g;

// --- host names ---
// Three or more labels are a host name. Two labels are one only with a well-known ending, so that
// file names such as app.exe and names such as ASP.NET survive.
const FQDN_RE =
  /(?<![\w.-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.){2,}[A-Za-z][A-Za-z0-9-]{1,62}(?![\w-]|\.\w)/g;
const TWO_LABEL_HOST_RE =
  /(?<![\w.-])(?!(?:system|asp|ado|vb|microsoft)\.)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.(?:corp|local|localdomain|lan|internal|intranet|home|domain|priv|private|ad|test|example|com|net|org|edu|gov|info|biz|cloud|tech|dev|io|co|eu|be|nl|de|fr|uk|lu|ie|ch|at|es|pt|it|pl|cz|dk|se|no|fi|us|ca|au)(?![\w-]|\.\w)/gi;

// --- secrets ---
const SECRET_HINT_RE =
  /pass|pwd|secret|token|api.?key|securestring|bearer|basic|\buser\b|\bnet1?(?:\.exe)?\s+use\b|[-/](?:r?p|r?u|pw|username|login|credential|e[a-z]{0,13})\b/i;
const SECRET_VALUE = String.raw`("[^"]*"|'[^']*'|[^\s"',;&]+)`;
const SWITCH_VALUE = String.raw`("[^"]*"|'[^']*'|[^\s"']+)`;
const ACCOUNT_SWITCH_RES = [
  new RegExp(String.raw`((?<!\w)[-/](?:username|user|ru|login|credential)(?:\s+|[:=]\s*))${SWITCH_VALUE}`, "gi"),
  new RegExp(
    String.raw`(\b(?:psexec(?:64)?|winrs|sqlcmd|osql|mysql|schtasks|tasklist|taskkill)(?:\.exe)?\s[^\r\n]*?\s[-/]u(?:\s+|:))${SWITCH_VALUE}`,
    "gi",
  ),
];
/** Each pattern keeps its first group and masks the second one. */
const SECRET_RES = [
  new RegExp(
    String.raw`((?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key)["']?\s*[:=]\s*)${SECRET_VALUE}`,
    "gi",
  ),
  new RegExp(
    String.raw`((?<!\w)[-/](?:password|passwd|passphrase|pass|pwd|pw|rp|token|secret)(?:\s+|[:=]\s*))${SWITCH_VALUE}`,
    "gi",
  ),
  // A bare -p means something else in most programs.
  new RegExp(
    String.raw`(\b(?:psexec(?:64)?|plink|pscp|putty|winrs|sqlcmd|osql|mysql|schtasks|tasklist|taskkill)(?:\.exe)?\s[^\r\n]*?\s[-/]p(?:\s+|:))${SWITCH_VALUE}`,
    "gi",
  ),
  // net use X: \\server\share [password] /user:name [password]
  /(\bnet1?(?:\.exe)?\s+use\s[^\r\n]*?\/user:(?:"[^"]*"|\S+)\s+)([^\s/]\S*)/gi,
  /(\bnet1?(?:\.exe)?\s+use\s+(?:(?:[a-z]:|\*)\s+)?\\\\\S+\s+)([^\s/]\S*)/gi,
  // The command itself, as base64.
  /((?<!\w)[-/]e[a-z]{0,13}\s+)([A-Za-z0-9+/]{20,}={0,2})/gi,
  new RegExp(String.raw`(ConvertTo-SecureString\s+(?:-String\s+)?)${SECRET_VALUE}`, "gi"),
  /(\bnet1?(?:\.exe)?\s+user\s+)([^\s/]\S*(?:\s+[^\s/]\S*)?)/gi,
  /(\bAuthorization:\s*(?:Basic|Bearer)\s+|\bBearer\s+(?=\S*[\d._=-]))([\w.~+/=-]+)/gi,
];
const URL_LOGIN_RE = /(?<=:\/\/)[^\s/@"'<>]+(?=@)/g;
const URL_PATH_RE = /(?<=\b(?:https?|ftps?|wss?|ldaps?):\/\/[^\s/"'<>]+)\/[^\s"'<>)\]]*[^\s"'<>)\].,;:!?/]/gi;

// --- field names ---
const IDENTITY_KEY_RE =
  /(user(name)?|account|upn|principal|subject.*user|target.*user|machineaccount|email|membername|ownername|callername|attributevalue$|(^|[._])(displayname|fullname|givenname|surname)$)/i;
const DISTINGUISHED_KEY_RE = /(?:^|[a-z._])DN$/;
/** Case-sensitive on purpose: TargetUserSid is an identity, SSID the name of a wireless network. */
const SID_KEY_RE = /(?:^|[^A-Za-z]|[a-z])(?:Sid|SID)|(?:^|[._])sid/;
const EMAIL_KEY_RE = /(email|mail)/i;
const HOST_KEY_RE =
  /(computer|host(name)?|workstation|machine|servername|clientname$|dnshostname|bssid$|mac(addr(ess)?)?$|stationid$|targetinfo$)/i;
const DOMAIN_KEY_RE = /(domain(name)?|queryname|(^|[._])query|realm|(^|[._])ssid)$/i;
const PATH_KEY_RE =
  /(path|filename|image|executable|process(?!_?id)(name)?|command(line)?|directory|folder|sharename|objectname|relativetargetname|taskname|scriptblock|contextinfo|(^|[._])(payload|application)$)/i;
const IP_KEY_RE = /(^|[._])(ip|ipaddress|sourceaddress|destinationaddress|remoteaddress|clientaddress|address)$/i;
const SOURCE_KEY_RE = /(^|[._])(source|sourcename|sourcefile|logfile)$/i;

/**
 * Words that EventLens itself and Windows use in titles and reasons. An account or computer with such a
 * name is masked in its own field; replacing the word everywhere would only make the report unreadable.
 */
const EVERYDAY_WORDS = new Set(
  (
    "account accounts activity address admin administrator analysis application audit auditing burst cause channel " +
    "client computer crash created data default device dns domain error event events evidence failed failure group " +
    "guest host identity incident information install installed kernel local lockout log logon logs machine member " +
    "microsoft name network none normal null of on power process program public record recorded records report " +
    "disabled enabled false true yes reporting root same security sequence server service services session shutdown sign-in single source started " +
    "startup stopped system test time timeout unexpected unknown unavailable user users warning window windows"
  ).split(" "),
);
/** Values whose field name says nothing or misleads, by provider and event: a DCOM permission error carries domain and account. */
const POSITIONAL_FIELDS = new Map<string, Record<string, RedactionCategory>>([
  ["microsoft-windows-distributedcom 10016", { param6: "domains", param7: "identities" }],
  ["microsoft-windows-security-auditing 4769", { ServiceName: "identities" }],
  ["microsoft-windows-networkprofile 10000", { Name: "domains", Description: "domains" }],
  ["microsoft-windows-networkprofile 10001", { Name: "domains", Description: "domains" }],
  [
    "microsoft-windows-terminalservices-remoteconnectionmanager 1149",
    { Param1: "identities", Param2: "domains", Param3: "ips" },
  ],
  ["microsoft-windows-printservice 307", { Param2: "paths", Param3: "identities", Param4: "hosts", Param5: "paths" }],
]);
/** The account name in a profile path such as C:\Users\smith\ or /home/smith/. */
const PROFILE_FOLDER_RE =
  /(?:\\|[A-Za-z]:\/)Users[\\/]+([^\\/:*?"<>|\r\n]{3,64})[\\/]|(?:^|[\s"'=(])\/home\/([^/\s]{3,64})\//gi;
const SHARED_PROFILES = new Set(["all users", "default user", "defaultapppool", "public"]);
const REPLACEMENT_RE = /^\[REDACTED_[A-Z]+(?:_\d+)?\]$/;
const PATTERNED_RE = /\[REDACTED_[A-Z]+(?:_\d+)?\]/;
const ALL_REPLACEMENTS_RE = /\[REDACTED_[A-Z]+(?:_\d+)?\]/g;

/** Consistent pseudonyms: the same value always maps to the same numbered token. */
class Pseudonyms {
  private readonly tokens = new Map<string, string>();
  readonly distinct: Record<RedactionCategory, number> = {
    hosts: 0,
    identities: 0,
    emails: 0,
    ips: 0,
    paths: 0,
    domains: 0,
    sources: 0,
    secrets: 0,
  };

  token(category: RedactionCategory, value: string): string {
    const key = `${category}\u0000${value.trim().toLocaleLowerCase()}`;
    const existing = this.tokens.get(key);
    if (existing) return existing;
    this.distinct[category] += 1;
    const token = `[REDACTED_${LABELS[category]}_${this.distinct[category]}]`;
    this.tokens.set(key, token);
    return token;
  }
}

type FieldLookup = (key: string) => RedactionCategory | null;
type Context = { category: FieldLookup; names: Pseudonyms; summary: RedactionSummary; known: KnownMatcher | null };

function increment(summary: RedactionSummary, category: RedactionCategory): void {
  summary[category] += 1;
  summary.total += 1;
}

function positionalCategory(event: EventItem, key: string): RedactionCategory | undefined {
  return POSITIONAL_FIELDS.get(`${event.provider.toLowerCase()} ${event.event_id}`)?.[
    key.slice(key.lastIndexOf(".") + 1)
  ];
}

export function fieldCategory(path: string): RedactionCategory | null {
  // "UserData" is where Windows puts the field, not what it holds.
  const key = path.replace(/^(?:User|Event)Data\./, "");
  if (EMAIL_KEY_RE.test(key)) return "emails";
  if (SID_KEY_RE.test(key) || IDENTITY_KEY_RE.test(key) || DISTINGUISHED_KEY_RE.test(key)) return "identities";
  if (DOMAIN_KEY_RE.test(key)) return "domains";
  if (HOST_KEY_RE.test(key)) return "hosts";
  if (PATH_KEY_RE.test(key)) return "paths";
  if (IP_KEY_RE.test(key)) return "ips";
  if (SOURCE_KEY_RE.test(key)) return "sources";
  return null;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Matches every known structured value in one pass. Building a single
 * alternation once per redaction run replaces the previous per-string,
 * per-value RegExp construction that made redaction quadratic.
 */
type KnownMatcher = {
  pattern: RegExp | null;
  byValue: Map<string, KnownValue>;
  /** Long values such as command lines, by their first characters: a pattern of them all would be megabytes. */
  long: Map<string, string[]>;
};
const LONG_VALUE_CHARS = 32;
const VALUE_START_RE = /(?<![\p{L}\p{N}])\S/gu;

/** Names inside a combined value: PC.corp.example → PC, DOMAIN\user and user@domain → both parts. */
function* partsOf({ value, category }: KnownValue): Generator<[string, KnownValue]> {
  if (category === "hosts") {
    const name = value.replace(/^\\+/, "");
    yield [name, { value, category }];
    const label = name.split(".")[0];
    if (label !== name && /\D/.test(label)) yield [label, { value, category }];
  } else if (category === "identities" || category === "emails") {
    const account = /^([^\\@]+)\\([^\\@]+)$/.exec(value);
    const address = /^([^\\@]+)@([^\\@]+)$/.exec(value);
    const [user, domain] = account ? [account[2], account[1]] : address ? [address[1], address[2]] : [];
    if (user) yield [user, { value: user, category: "identities" }];
    if (domain) yield [domain, { value: domain, category: "domains" }];
  }
}

function collectKnownValues(source: Analysis, lookup: FieldLookup): KnownMatcher | null {
  const byValue = new Map<string, KnownValue>();
  const add = (value: string, category: RedactionCategory, known?: KnownValue) => {
    const candidate = value.trim();
    if (candidate.length < 2 || REPLACEMENT_RE.test(candidate) || /^\d{1,4}$/.test(candidate)) return;
    const key = candidate.toLocaleLowerCase();
    if (!EVERYDAY_WORDS.has(key) && !byValue.has(key)) byValue.set(key, known ?? { value: candidate, category });
  };
  const addProfiles = (text: string) => {
    for (const [, windows, unix] of text.matchAll(PROFILE_FOLDER_RE)) {
      const name = (windows ?? unix).trim();
      if (!SHARED_PROFILES.has(name.toLowerCase())) add(name, "identities");
    }
  };
  for (const event of source.events) {
    add(event.computer ?? "", "hosts");
    addProfiles(event.summary);
    for (const [key, value] of Object.entries(event.fields ?? {})) {
      const category = lookup(key) ?? positionalCategory(event, key);
      if (category) add(value, category);
      addProfiles(value);
    }
  }
  for (const item of [...byValue.values()]) for (const [part, known] of partsOf(item)) add(part, known.category, known);
  if (!byValue.size) return null;
  const values = [...byValue.keys()].sort((a, b) => b.length - a.length);
  const long: KnownMatcher["long"] = new Map();
  for (const value of values) {
    if (value.length < LONG_VALUE_CHARS) break;
    const start = value.slice(0, LONG_VALUE_CHARS);
    const group = long.get(start);
    if (group) group.push(value);
    else long.set(start, [value]);
  }
  const alternatives = values.filter((value) => value.length < LONG_VALUE_CHARS).map(escapeRegExp);
  // Earlier replacements match first, so a computer called HOST cannot damage [REDACTED_HOST_1].
  const pattern = `\\[REDACTED_[A-Z]+(?:_\\d+)?\\]|(?<![\\p{L}\\p{N}])(?:${alternatives.join("|")})(?![\\p{L}\\p{N}])`;
  return { pattern: alternatives.length ? new RegExp(pattern, "giu") : null, byValue, long };
}

function replaceLongValues(value: string, context: Context, { long, byValue }: KnownMatcher): string {
  const folded = value.toLocaleLowerCase();
  if (value.length < LONG_VALUE_CHARS || !long.size || folded.length !== value.length) return value;
  let result = "";
  let done = 0;
  for (const { index } of value.matchAll(VALUE_START_RE)) {
    if (index < done) continue;
    const found = long
      .get(folded.slice(index, index + LONG_VALUE_CHARS))
      ?.find((known) => folded.startsWith(known, index) && !/^[\p{L}\p{N}]/u.test(value.slice(index + known.length)));
    const item = found && byValue.get(found);
    if (!item) continue;
    increment(context.summary, item.category);
    result += value.slice(done, index) + context.names.token(item.category, item.value);
    done = index + found.length;
  }
  return result + value.slice(done);
}

function replaceKnownValues(value: string, context: Context): string {
  if (!context.known) return value;
  const { pattern, byValue } = context.known;
  if (!pattern) return value;
  pattern.lastIndex = 0;
  return value.replace(pattern, (match) => {
    if (match.startsWith("[REDACTED_")) return match;
    // The pattern folds case slightly wider than toLocaleLowerCase; such a match is masked too.
    const item = byValue.get(match.toLocaleLowerCase()) ?? { value: match, category: "identities" as const };
    increment(context.summary, item.category);
    return context.names.token(item.category, item.value);
  });
}

function isValidIpv4(value: string): boolean {
  const octets = value.split(".").map(Number);
  return octets.length === 4 && octets.every((octet) => Number.isInteger(octet) && octet >= 0 && octet <= 255);
}

function isValidIpv6(value: string): boolean {
  const withoutZone = value.split("%")[0];
  const pieces = withoutZone.split(":");
  const hasCompression = withoutZone.includes("::");
  if (withoutZone.includes(":::")) return false;
  const expandedCount = pieces.reduce((count, piece) => {
    if (!piece) return count;
    if (piece.includes(".")) return count + 2;
    return count + 1;
  }, 0);
  if (hasCompression ? expandedCount >= 8 : expandedCount !== 8) return false;
  return pieces
    .filter(Boolean)
    .every((piece) => (piece.includes(".") ? isValidIpv4(piece) : /^[0-9A-Fa-f]{1,4}$/.test(piece)));
}

function replacePattern(
  value: string,
  pattern: RegExp,
  category: RedactionCategory,
  context: Context,
  validate?: (match: string) => boolean,
): string {
  return value.replace(pattern, (match: string) => {
    if (validate && !validate(match)) return match;
    increment(context.summary, category);
    return context.names.token(category, match);
  });
}

function redactPaths(value: string, context: Context): string {
  let next = value.replace(QUOTED_PATH_RE, (match: string, _quote: string, _root: string, path: string) => {
    if (!path) return match;
    increment(context.summary, "paths");
    return context.names.token("paths", path);
  });
  next = next.replace(UNQUOTED_PATH_RE, (match: string) => {
    const path = match.trimEnd();
    increment(context.summary, "paths");
    return context.names.token("paths", path) + match.slice(path.length);
  });
  next = replacePattern(next, HOME_PATH_RE, "paths", context);
  return replacePattern(next, UNC_HOST_RE, "hosts", context);
}

function redactSecrets(value: string, context: Context): string {
  const accounts = ACCOUNT_SWITCH_RES.reduce(
    (text, pattern) =>
      text.replace(pattern, (match: string, lead: string, account: string) => {
        if (/^(?:\$|\/|-|\[REDACTED_)/.test(account)) return match;
        increment(context.summary, "identities");
        return lead + context.names.token("identities", account);
      }),
    value,
  );
  return SECRET_RES.reduce(
    (text, pattern) =>
      text.replace(pattern, (match: string, lead: string, secret: string) => {
        if (REPLACEMENT_RE.test(secret)) return match;
        increment(context.summary, "secrets");
        return lead + context.names.token("secrets", secret);
      }),
    accounts,
  );
}

function redactText(value: string, context: Context): string {
  if (!value) return value;
  // Every pattern below has a required literal. Skip scans that cannot match.
  let next = context.known ? replaceLongValues(value, context, context.known) : value;
  if (next.includes("://")) {
    next = replacePattern(next, URL_LOGIN_RE, "secrets", context);
    next = replacePattern(next, URL_PATH_RE, "paths", context);
  }
  if (next.includes("=")) next = replacePattern(next, DISTINGUISHED_NAME_RE, "identities", context);
  if (SECRET_HINT_RE.test(next)) next = redactSecrets(next, context);
  if (next.includes("\\") || next.includes("/")) next = redactPaths(next, context);
  if (next.includes("@")) next = replacePattern(next, EMAIL_RE, "emails", context);
  if (next.includes("\\")) next = replacePattern(next, DOMAIN_IDENTITY_RE, "identities", context);
  if (next.includes("-")) next = replacePattern(next, SID_RE, "identities", context);
  if (next.includes("$")) next = replacePattern(next, MACHINE_ACCOUNT_RE, "identities", context);
  if (next.includes("-") || next.includes(":")) next = replacePattern(next, MAC_RE, "hosts", context);
  if (next.includes(":") && next.includes("."))
    next = replacePattern(next, IPV4_MAPPED_IPV6_RE, "ips", context, isValidIpv6);
  if (next.includes(".")) next = replacePattern(next, IPV4_RE, "ips", context, isValidIpv4);
  if (next.includes(":")) next = replacePattern(next, IPV6_RE, "ips", context, isValidIpv6);
  next = replaceKnownValues(next, context);
  if (!next.includes(".")) return next;
  next = replacePattern(next, FQDN_RE, "domains", context);
  return replacePattern(next, TWO_LABEL_HOST_RE, "domains", context);
}

type Remaining = { untouched: Set<string>; partly: Set<string> };

function redactField(event: EventItem, key: string, value: string, context: Context, remaining: Remaining): string {
  const category = context.category(key) ?? positionalCategory(event, key);
  if (category && value) {
    increment(context.summary, category);
    return context.names.token(category, value);
  }
  const next = redactText(value, context);
  if (next !== value) {
    if (/[\p{L}\p{N}]/u.test(next.replace(ALL_REPLACEMENTS_RE, ""))) remaining.partly.add(key);
  } else if (value && !PATTERNED_RE.test(value)) remaining.untouched.add(key);
  return next;
}

function redactEvent(event: EventItem, context: Context, remaining: Remaining): EventItem {
  const fields = Object.fromEntries(
    Object.entries(event.fields ?? {}).map(([key, value]) => [key, redactField(event, key, value, context, remaining)]),
  );
  let computer = event.computer ?? "";
  if (computer) {
    increment(context.summary, "hosts");
    computer = context.names.token("hosts", computer);
  }
  return {
    ...event,
    computer,
    provider: replaceKnownValues(event.provider, context),
    ...(event.channel ? { channel: replaceKnownValues(event.channel, context) } : {}),
    summary: redactText(event.summary, context),
    fields,
  };
}

function redactCampaign(campaign: Campaign, context: Context): Campaign {
  return {
    ...campaign,
    title: redactText(campaign.title, context),
    reasons: campaign.reasons.map((reason) => redactText(reason, context)),
  };
}

/** Reports progress as (events done, events total), at most every 2,000 events. */
export type RedactionProgress = (done: number, total: number) => void;

export function redactAnalysis(source: Analysis, onProgress?: RedactionProgress): RedactionResult {
  const names = new Pseudonyms();
  const files = source.sources?.length || (source.source ? 1 : 0);
  const summary: RedactionSummary = {
    hosts: 0,
    identities: 0,
    emails: 0,
    ips: 0,
    paths: 0,
    domains: 0,
    sources: files,
    secrets: 0,
    total: files,
    untouchedFieldKeys: [],
    untouchedFieldCount: 0,
    partlyMaskedFieldKeys: [],
    partlyMaskedFieldCount: 0,
    distinct: names.distinct,
  };
  // Field names repeat across records. Keep this cache local to the investigation.
  const categories = new Map<string, RedactionCategory | null>();
  const category: FieldLookup = (key) => {
    const existing = categories.get(key);
    if (existing !== undefined) return existing;
    const value = fieldCategory(key);
    categories.set(key, value);
    return value;
  };
  const context: Context = { category, names, summary, known: collectKnownValues(source, category) };
  const remaining: Remaining = { untouched: new Set(), partly: new Set() };
  const total = source.events.length;
  const events = source.events.map((event, index) => {
    if (onProgress && index % 2_000 === 0) onProgress(index, total);
    return redactEvent(event, context, remaining);
  });
  onProgress?.(total, total);
  const incidents = source.incidents.map((incident) => ({
    ...incident,
    title: redactText(incident.title, context),
    reasons: incident.reasons.map((reason) => redactText(reason, context)),
  }));
  const campaigns = source.campaigns?.map((campaign) => redactCampaign(campaign, context));
  const listed = (keys: Set<string>) => [...keys].sort((a, b) => a.localeCompare(b)).slice(0, MAX_UNTOUCHED_KEYS);
  summary.untouchedFieldKeys = listed(remaining.untouched);
  summary.untouchedFieldCount = remaining.untouched.size;
  summary.partlyMaskedFieldKeys = listed(remaining.partly);
  summary.partlyMaskedFieldCount = remaining.partly.size;
  // File names are masked outside the numbered pseudonyms; each file is one distinct value.
  summary.distinct = { ...names.distinct, sources: names.distinct.sources + files };
  return {
    analysis: {
      ...source,
      source: "[REDACTED_SOURCE].evtx",
      ...(source.sources
        ? { sources: source.sources.map((file, index) => ({ ...file, name: `[REDACTED_SOURCE] ${index + 1}.evtx` })) }
        : {}),
      events,
      incidents,
      ...(campaigns ? { campaigns } : {}),
    },
    summary,
  };
}
