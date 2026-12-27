//! A parity port of `backend/app/normalize.py::normalize_record`.
//!
//! The contract is strict: for every record this module returns `Some`, the
//! Python normalizer, given `json.loads` of the same JSON text, returns an
//! identical `NormalizedEvent`.  Wherever Python semantics are hard to mirror
//! exactly (floats, non-ASCII case folding, non-canonical timestamps, Python
//! `int()` string parsing beyond plain ASCII digits, the sha256 fallback id,
//! inputs that make the Python code raise or loop) this module returns `None`
//! ("defer") and the caller hands the record to the Python normalizer.  A
//! deferral costs speed, never correctness.

use indexmap::IndexMap;
use serde_json::{Map, Value};

const AUTH_EVENT_IDS: [u64; 11] = [4624, 4625, 4634, 4647, 4648, 4672, 4740, 4768, 4769, 4771, 4776];
const ACCOUNT_CHANGE_EVENT_IDS: [u64; 4] = [4720, 4728, 4732, 4756];
const AUDIT_FAILURE_KEYWORD: u64 = 0x0010_0000_0000_0000;
const AUDIT_SUCCESS_KEYWORD: u64 = 0x0020_0000_0000_0000;
const MAX_EVENT_ID: i128 = 4_294_967_295;
pub const MAX_RECORD_ID: i128 = 9_223_372_036_854_775_807;
const MAX_FIELDS: usize = 200;
const MAX_FIELD_KEY_CHARS: usize = 256;
const MAX_FIELD_VALUE_CHARS: usize = 1000;
const MAX_NESTING_DEPTH: usize = 16;
const MAX_PROVIDER_CHARS: usize = 256;
const MAX_CHANNEL_CHARS: usize = 256;
const MAX_COMPUTER_CHARS: usize = 256;
const MAX_SUMMARY_CHARS: usize = 512;
/// Marker: let the Python normalizer handle this record.
pub struct Defer;
type R<T> = Result<T, Defer>;

/// A UTC timestamp, already validated.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Timestamp {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub microsecond: u32,
}

#[derive(Debug, Clone)]
pub struct Normalized {
    pub id: String,
    pub timestamp: Timestamp,
    pub provider: String,
    pub event_id: Option<u64>,
    pub level: String,
    pub channel: String,
    pub computer: String,
    pub category: &'static str,
    pub summary: String,
    pub outcome: Option<&'static str>,
    pub fields: IndexMap<String, String>,
}

/// Normalize one record's JSON text, or `None` to defer to Python.
///
/// `record_id` is the parser's record id after `_safe_record_id` (only ids in
/// `0..=i64::MAX` are passed).
pub fn normalize_json(data: &str, record_id: Option<u64>) -> Option<Normalized> {
    // serde_json accepts a strict subset of what `json.loads` accepts (no
    // NaN/Infinity, lone surrogates or nesting beyond 128); anything it rejects
    // goes to Python, which decides between a result and a skipped record.
    let payload: Value = serde_json::from_str(data).ok()?;
    normalize_value(&payload, record_id)
}

pub fn normalize_value(payload: &Value, record_id: Option<u64>) -> Option<Normalized> {
    normalize(payload, record_id).ok()
}

fn normalize(payload: &Value, record_id: Option<u64>) -> R<Normalized> {
    let payload = payload.as_object().ok_or(Defer)?;
    let event = match payload.get("Event") {
        Some(value) => value.as_object().ok_or(Defer)?,
        None => payload,
    };
    let empty = Map::new();
    let system = match event.get("System") {
        Some(Value::Object(map)) => map,
        _ => &empty,
    };
    let event_id = integer(system.get("EventID"), 0, MAX_EVENT_ID)?.map(|value| value as u64);
    let provider = provider(system)?;
    let channel = bounded_text(scalar(system.get("Channel")), MAX_CHANNEL_CHARS, "")?;
    let computer = bounded_text(scalar(system.get("Computer")), MAX_COMPUTER_CHARS, "")?;
    let level = level(system)?;
    let mut fields: IndexMap<String, String> = IndexMap::new();
    if let Some(value) = event.get("EventData") {
        flatten("EventData", value, &mut fields, 0)?;
    }
    if let Some(value) = event.get("UserData") {
        flatten("UserData", value, &mut fields, 0)?;
    }
    let category = classify(&provider, event_id, &channel)?;
    let stable_id = match integer(system.get("EventRecordID"), 0, MAX_RECORD_ID)? {
        Some(value) => value,
        None => match record_id {
            Some(value) if (value as i128) <= MAX_RECORD_ID => value as i128,
            // The sha256 fallback id hashes Python's json.dumps of the event.
            _ => return Err(Defer),
        },
    }
    .to_string();
    let timestamp = event_timestamp(system)?;
    let summary = truncate(&summarize(&provider, event_id, category, &fields)?, MAX_SUMMARY_CHARS);
    let outcome = outcome(system)?;
    Ok(Normalized {
        id: stable_id,
        timestamp,
        provider,
        event_id,
        level,
        channel,
        computer,
        category,
        summary,
        outcome,
        fields,
    })
}

// ---------------------------------------------------------------- helpers

/// `value[:limit]` on a Python str (code points).
fn truncate(value: &str, limit: usize) -> String {
    match value.char_indices().nth(limit) {
        Some((index, _)) => value[..index].to_string(),
        None => value.to_string(),
    }
}

/// Python `str(value)` for the JSON values whose rendering is unambiguous.
fn py_str(value: &Value) -> R<String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Bool(true) => Ok("True".to_string()),
        Value::Bool(false) => Ok("False".to_string()),
        Value::Null => Ok("None".to_string()),
        Value::Number(number) if number.is_u64() || number.is_i64() => Ok(number.to_string()),
        _ => Err(Defer),
    }
}

/// Python truthiness.
fn truthy(value: Option<&Value>) -> R<bool> {
    Ok(match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => {
            if let Some(unsigned) = number.as_u64() {
                unsigned != 0
            } else if let Some(signed) = number.as_i64() {
                signed != 0
            } else {
                return Err(Defer);
            }
        }
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    })
}

/// `_bounded_text(value, limit, fallback)`.
fn bounded_text(value: Option<&Value>, limit: usize, fallback: &str) -> R<String> {
    match value {
        None | Some(Value::Null) => Ok(fallback.to_string()),
        Some(value) => Ok(truncate(&py_str(value)?, limit)),
    }
}

/// `_attributes(value)` for a dict: `value.get("#attributes", {})`.  A
/// non-dict `#attributes` makes the Python code raise, so defer.
fn attributes(map: &Map<String, Value>) -> R<Option<&Map<String, Value>>> {
    match map.get("#attributes") {
        None => Ok(None),
        Some(Value::Object(attrs)) => Ok(Some(attrs)),
        Some(_) => Err(Defer),
    }
}

/// `_scalar(value)`.
fn scalar(value: Option<&Value>) -> Option<&Value> {
    if let Some(Value::Object(map)) = value {
        for key in ["#text", "Value", "value"] {
            if let Some(child) = map.get(key) {
                return Some(child);
            }
        }
    }
    value
}

/// Parses `^[+-]?[0-9]+$`; `Some(None)` means "valid but outside i128".
fn parse_plain_decimal(text: &str) -> Option<Option<i128>> {
    let bytes = text.as_bytes();
    let (negative, digits) = match bytes.first()? {
        b'+' => (false, &bytes[1..]),
        b'-' => (true, &bytes[1..]),
        _ => (false, bytes),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value: i128 = 0;
    for digit in digits {
        value = match value.checked_mul(10).and_then(|v| v.checked_add(i128::from(digit - b'0'))) {
            Some(next) => next,
            None => return Some(None),
        };
    }
    Some(Some(if negative { -value } else { value }))
}

/// `_integer(value, minimum, maximum)`.
fn integer(value: Option<&Value>, minimum: i128, maximum: i128) -> R<Option<i128>> {
    let parsed: i128 = match scalar(value) {
        None | Some(Value::Null) | Some(Value::Bool(_)) => return Ok(None),
        Some(Value::Array(_)) | Some(Value::Object(_)) => return Ok(None),
        Some(Value::Number(number)) => {
            if let Some(unsigned) = number.as_u64() {
                i128::from(unsigned)
            } else if let Some(signed) = number.as_i64() {
                i128::from(signed)
            } else {
                return Err(Defer); // int(float) truncation, inf/nan: leave to Python
            }
        }
        Some(Value::String(text)) => match parse_plain_decimal(text) {
            Some(Some(value)) => value,
            Some(None) => return Ok(None), // a huge integer is outside every bound used here
            None => return Err(Defer),     // whitespace, underscores, Unicode digits, ...
        },
    };
    Ok(if minimum <= parsed && parsed <= maximum { Some(parsed) } else { None })
}

fn provider(system: &Map<String, Value>) -> R<String> {
    match system.get("Provider") {
        Some(Value::Object(map)) => {
            let from_attributes = attributes(map)?.and_then(|attrs| attrs.get("Name"));
            let chosen = if truthy(from_attributes)? { from_attributes } else { map.get("Name") };
            bounded_text(chosen, MAX_PROVIDER_CHARS, "Unknown provider")
        }
        other => bounded_text(other, MAX_PROVIDER_CHARS, "Unknown provider"),
    }
}

fn level(system: &Map<String, Value>) -> R<String> {
    let raw = system.get("Level");
    let level = match integer(raw, 0, 5)? {
        Some(0) | Some(4) => "information".to_string(),
        Some(1) => "critical".to_string(),
        Some(2) => "error".to_string(),
        Some(3) => "warning".to_string(),
        Some(5) => "verbose".to_string(),
        Some(_) => unreachable!("bounded to 0..=5"),
        None => {
            let value = scalar(raw);
            if !truthy(value)? {
                "information".to_string()
            } else {
                let text = py_str(value.expect("truthy values exist"))?;
                if !text.is_ascii() {
                    return Err(Defer); // str.lower() special cases
                }
                text.to_ascii_lowercase()
            }
        }
    };
    Ok(truncate(&level, 32))
}

/// `_render_scalar(value)` (json.dumps rendering for non-strings).
fn render_scalar(value: &Value) -> R<String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Null => Ok("null".to_string()),
        Value::Bool(true) => Ok("true".to_string()),
        Value::Bool(false) => Ok("false".to_string()),
        Value::Number(number) if number.is_u64() || number.is_i64() => Ok(number.to_string()),
        _ => Err(Defer), // float repr
    }
}

/// `_store_field(output, key, value, MAX_FIELDS)`.
fn store_field(output: &mut IndexMap<String, String>, key: &str, value: String) {
    let bounded_key = truncate(if key.is_empty() { "value" } else { key }, MAX_FIELD_KEY_CHARS);
    if !output.contains_key(&bounded_key) {
        output.insert(bounded_key, value);
        return;
    }
    // The number replaces the end of a key at the length limit, so every number
    // gives a new candidate and a free one exists within MAX_FIELDS attempts.
    let mut number = 2usize;
    while output.len() < MAX_FIELDS {
        let suffix = format!("#{number}");
        let suffix_key = truncate(&bounded_key, MAX_FIELD_KEY_CHARS - suffix.len()) + &suffix;
        if !output.contains_key(&suffix_key) {
            output.insert(suffix_key, value);
            return;
        }
        number += 1;
    }
}

/// `_flatten(prefix, value, output, MAX_FIELDS, depth)`.
fn flatten(prefix: &str, value: &Value, output: &mut IndexMap<String, String>, depth: usize) -> R<()> {
    if output.len() >= MAX_FIELDS {
        return Ok(());
    }
    let key = if prefix.is_empty() { "value" } else { prefix };
    if depth > MAX_NESTING_DEPTH {
        store_field(output, key, "[nested value truncated]".to_string());
        return Ok(());
    }
    match value {
        Value::Object(map) => {
            for (child_key, child) in map {
                if child_key == "#attributes" {
                    continue;
                }
                let next_prefix =
                    if prefix.is_empty() { child_key.clone() } else { format!("{prefix}.{child_key}") };
                flatten(&next_prefix, child, output, depth + 1)?;
                if output.len() >= MAX_FIELDS {
                    return Ok(());
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                flatten(&format!("{prefix}[{index}]"), child, output, depth + 1)?;
                if output.len() >= MAX_FIELDS {
                    return Ok(());
                }
            }
            Ok(())
        }
        scalar_value => {
            let rendered = truncate(&render_scalar(scalar_value)?, MAX_FIELD_VALUE_CHARS);
            store_field(output, key, rendered);
            Ok(())
        }
    }
}

/// Python `str.isspace()` restricted to ASCII.
fn is_py_ascii_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r' | '\x1c' | '\x1d' | '\x1e' | '\x1f')
}

/// `_fold(value)` = `value.strip().casefold()`, ASCII only (callers check).
fn fold(value: &str) -> String {
    value.trim_matches(is_py_ascii_space).to_ascii_lowercase()
}

fn classify(provider: &str, event_id: Option<u64>, channel: &str) -> R<&'static str> {
    if !provider.is_ascii() || !channel.is_ascii() {
        return Err(Defer); // str.strip()/casefold() Unicode rules
    }
    let provider_fold = fold(provider);
    let channel_fold = fold(channel);
    let provider_lower = provider.to_ascii_lowercase();
    let channel_lower = channel.to_ascii_lowercase();
    let id_in = |ids: &[u64]| event_id.is_some_and(|id| ids.contains(&id));
    let eventlog_provider = provider_fold == "eventlog" || provider_fold == "microsoft-windows-eventlog";
    let security_audit = provider_fold == "microsoft-windows-security-auditing" && channel_fold == "security";

    if provider_fold == "service control manager" && channel_fold == "system" {
        return Ok("service");
    }
    let dns_client = provider_fold == "microsoft-windows-dns-client" && channel_fold == "system";
    if dns_client
        || ["networkprofile", "tcpip", "dhcp", "nlasvc"].iter().any(|token| provider_lower.contains(token))
    {
        return Ok("network");
    }
    if security_audit && id_in(&AUTH_EVENT_IDS) {
        return Ok("authentication");
    }
    let log_cleared = eventlog_provider
        && ((event_id == Some(1102) && channel_fold == "security")
            || (event_id == Some(104) && channel_fold == "system"));
    if log_cleared || (security_audit && id_in(&ACCOUNT_CHANGE_EVENT_IDS)) {
        return Ok("security");
    }
    // Rare, and their summaries depend on more fields: Python only.
    if (security_audit && id_in(&[4697, 4698, 4719]))
        || (provider_fold == "microsoft-windows-taskscheduler"
            && channel_fold == "microsoft-windows-taskscheduler/operational"
            && event_id == Some(106))
        || (provider_fold == "microsoft-windows-windows defender"
            && channel_fold == "microsoft-windows-windows defender/operational")
    {
        return Err(Defer);
    }
    // Error records (crash, hang, blue screen) are told apart by their fields;
    // they are rare, so that logic lives in Python only.
    if matches!(
        (event_id, provider_fold.as_str(), channel_fold.as_str()),
        (Some(1000), "application error", "application")
            | (Some(1001), "windows error reporting", "application")
            | (Some(1002), "application hang", "application")
            | (Some(1001), "microsoft-windows-wer-systemerrorreporting", "system")
    ) {
        return Err(Defer);
    }
    let kernel_general = provider_fold == "microsoft-windows-kernel-general" && channel_fold == "system";
    let kernel_power = provider_fold == "microsoft-windows-kernel-power" && channel_fold == "system";
    let event_log = eventlog_provider && channel_fold == "system";
    if (kernel_general && id_in(&[12, 13]))
        || (kernel_power && event_id == Some(41))
        || (event_log && id_in(&[6005, 6006, 6008]))
    {
        return Ok("system");
    }
    if channel_lower.contains("application") {
        return Ok("application");
    }
    Ok("other")
}

/// `fields.get(a) or fields.get(b) or ...` with str truthiness.
fn first_field<'a>(fields: &'a IndexMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().filter_map(|key| fields.get(*key)).find(|value| !value.is_empty()).map(String::as_str)
}

/// `sign_in_result(...) == "failure"` for the kinds that only a domain controller logs.
fn refused_by_domain(event_id: Option<u64>, fields: &IndexMap<String, String>) -> R<bool> {
    let Some(status) = fields.get("EventData.Status").filter(|status| !status.is_empty()) else {
        return Ok(false);
    };
    let hex = status.strip_prefix("0x").ok_or(Defer)?; // Python's int(text, 0) accepts more notations
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Defer);
    }
    let status = u64::from_str_radix(hex, 16).map_err(|_| Defer)?;
    Ok(match event_id {
        Some(4776) => !matches!(status, 0 | 0xC000_0071 | 0xC000_0224),
        _ => matches!(status, 0x6 | 0x12 | 0x18),
    })
}

fn summarize(
    provider: &str,
    event_id: Option<u64>,
    category: &str,
    fields: &IndexMap<String, String>,
) -> R<String> {
    let failed = category == "authentication"
        && match event_id {
            Some(4625) => true,
            Some(4768 | 4771 | 4776) => refused_by_domain(event_id, fields)?,
            _ => false,
        };
    let with = |found: Option<&str>, present: &dyn Fn(&str) -> String, absent: &str| match found {
        Some(value) => present(value),
        None => absent.to_string(),
    };
    Ok(match (category, event_id) {
        ("service", Some(7045)) => with(
            first_field(fields, &["EventData.ServiceName", "service"]),
            &|s| format!("Service installed: {s}"),
            "Service installed",
        ),
        ("security", Some(1102)) => "Security audit log cleared".to_string(),
        ("security", Some(104)) => with(
            first_field(fields, &["UserData.LogFileCleared.Channel"]),
            &|s| format!("Event log cleared: {s}"),
            "Event log cleared",
        ),
        ("security", Some(4720)) => with(
            first_field(fields, &["EventData.TargetUserName"]),
            &|s| format!("User account created: {s}"),
            "User account created",
        ),
        ("security", Some(4728 | 4732 | 4756)) => with(
            first_field(fields, &["EventData.TargetUserName"]),
            &|s| format!("Member added to security group {s}"),
            "Member added to a security group",
        ),
        ("authentication", Some(4740)) => with(
            first_field(fields, &["EventData.TargetUserName"]),
            &|s| format!("Account locked out: {s}"),
            "Account locked out",
        ),
        ("service", Some(7023 | 7024 | 7031 | 7034)) => with(
            first_field(fields, &["EventData.param1", "UserData.param1", "service"]),
            &|s| format!("{s} terminated unexpectedly"),
            "Service failure recorded",
        ),
        ("authentication", Some(4624)) => with(
            first_field(fields, &["EventData.TargetUserName", "TargetUserName"]),
            &|s| format!("Successful sign-in for {s}"),
            "Successful sign-in recorded",
        ),
        _ if failed => with(
            first_field(fields, &["EventData.TargetUserName", "TargetUserName"]),
            &|s| format!("Failed sign-in for {s}"),
            "Failed sign-in recorded",
        ),
        (_, Some(id)) => format!("{provider} event {id}"),
        (_, None) => format!("{provider} event"),
    })
}

fn is_leap(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// The canonical evtx rendering `YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z`, validated the
/// way `datetime.fromisoformat` validates it: digits after the sixth are cut off.  Anything else: `None`.
fn parse_canonical_utc(text: &str) -> Option<Timestamp> {
    let b = text.as_bytes();
    if b.len() < 20 || *b.last()? != b'Z' {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        let slice = b.get(range)?;
        if slice.is_empty() || !slice.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some(slice.iter().fold(0u32, |acc, d| acc * 10 + u32::from(d - b'0')))
    };
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = digits(0..4)? as i32;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    let second = digits(17..19)?;
    let microsecond = match b.len() {
        20 => 0,
        len if (22..=30).contains(&len) && b[19] == b'.' => {
            digits(20..len - 1)?;
            let end = (len - 1).min(26);
            digits(20..end)? * 10u32.pow((26 - end) as u32)
        }
        _ => return None,
    };
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => return None,
    };
    if year < 1 || day < 1 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(Timestamp {
        year,
        month: month as u8,
        day: day as u8,
        hour: hour as u8,
        minute: minute as u8,
        second: second as u8,
        microsecond,
    })
}

/// Only the `event` source is handled natively: a canonical
/// `TimeCreated.#attributes.SystemTime`.  Record-time fallbacks defer.
fn event_timestamp(system: &Map<String, Value>) -> R<Timestamp> {
    let raw = match system.get("TimeCreated") {
        Some(Value::Object(map)) => attributes(map)?.and_then(|attrs| attrs.get("SystemTime")),
        _ => None,
    };
    match raw {
        Some(Value::String(text)) => parse_canonical_utc(text).ok_or(Defer),
        _ => Err(Defer),
    }
}

/// Low 64 bits of `int(text, 0)` for the plain hex/decimal spellings.
fn parse_keywords_text(text: &str) -> R<u64> {
    let (negative, body) = match text.as_bytes().first() {
        Some(b'+') => (false, &text[1..]),
        Some(b'-') => (true, &text[1..]),
        _ => (false, text),
    };
    let magnitude: u64 = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Defer);
        }
        // Only the low 64 bits matter for the keyword masks.
        let tail = &hex[hex.len().saturating_sub(16)..];
        u64::from_str_radix(tail, 16).map_err(|_| Defer)?
    } else {
        let valid = !body.is_empty()
            && body.bytes().all(|c| c.is_ascii_digit())
            && (!body.starts_with('0') || body.bytes().all(|c| c == b'0'));
        if !valid || body.len() > 38 {
            return Err(Defer);
        }
        let value: u128 = body.parse().map_err(|_| Defer)?;
        value as u64
    };
    Ok(if negative { magnitude.wrapping_neg() } else { magnitude })
}

fn outcome(system: &Map<String, Value>) -> R<Option<&'static str>> {
    let bits: u64 = match scalar(system.get("Keywords")) {
        None | Some(Value::Null) | Some(Value::Bool(_)) => return Ok(None),
        Some(Value::Array(_)) | Some(Value::Object(_)) => return Ok(None), // int() TypeError
        Some(Value::Number(number)) => {
            if let Some(unsigned) = number.as_u64() {
                unsigned
            } else if let Some(signed) = number.as_i64() {
                signed as u64 // two's complement low bits, like Python's &
            } else {
                return Err(Defer);
            }
        }
        Some(Value::String(text)) => parse_keywords_text(text)?,
    };
    Ok(if bits & AUDIT_FAILURE_KEYWORD != 0 {
        Some("failure")
    } else if bits & AUDIT_SUCCESS_KEYWORD != 0 {
        Some("success")
    } else {
        None
    })
}
