//! Diverge logs, as `diverge run logs` prints them, and how they become
//! ledger records.
//!
//! One request, `logs`, reads any log. `of` names the subject: a tool
//! (`{"type":"tool","template":…,"owner":…}`), an agent, an account or
//! an administrator. Reading a tool's log needs the `logs` grant over
//! tools, an agent's the `logs` grant over agents.
//!
//! Each printed line is `{"item":{"<kind>":{…}}}` per entry, `"watch"`
//! once between history and live entries when watching, `"forbidden"`,
//! or `{"error":…}`. An entry carries `logs_index` (counting up by one
//! from 1, never repeated), `created` (when the daemon kept it, RFC 3339
//! UTC) and `type`.
//!
//! A tool's log holds `call` (`caller`, `name`, `arguments`), answered
//! exactly once by `call_result` (`call`, `result`), `call_error`
//! (`call`, `error`) or `call_interrupted` (`call`); `read` (`caller`,
//! `uri`) answered the same way; `notification` (`to`, `notification`);
//! `error`; `command` (`path`, `request`, `allowed`); and the run's
//! `deployed`, `active`, `inactive`, `undeployed`.
//!
//! # Content
//!
//! Arguments, results, errors, resource URIs, notifications and command
//! bodies can hold anything a caller sent or a tool returned, secrets
//! included. By default they are left out and only their SHA-256 (of
//! their canonical JSON) is recorded, so a holder of the content can
//! later show it matches. `--include-content` records them too.

use diverge_sdk::shared::canonical;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

/// One printed `logs` line.
#[derive(Debug, Clone, PartialEq)]
pub enum LogFrame {
    /// An entry: the subject's kind (`tool`, `agent`, `account`,
    /// `admin`) and the entry.
    Item {
        kind: String,
        entry: Map<String, Value>,
    },
    Watch,
    Forbidden,
    Error(Value),
}

/// Parse one printed line. Blank lines are `Ok(None)`.
pub fn parse_line(line: &str) -> Result<Option<LogFrame>, String> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(line).map_err(|e| format!("not JSON: {e}: {line}"))?;
    if let Some(word) = value.as_str() {
        return match word {
            "watch" => Ok(Some(LogFrame::Watch)),
            "forbidden" => Ok(Some(LogFrame::Forbidden)),
            other => Err(format!("unknown logs frame {other:?}")),
        };
    }
    let object = value
        .as_object()
        .filter(|o| o.len() == 1)
        .ok_or_else(|| format!("not a logs frame: {value}"))?;
    let (key, payload) = object.iter().next().expect("one member");
    match key.as_str() {
        "error" => Ok(Some(LogFrame::Error(payload.clone()))),
        "item" => {
            let inner = payload
                .as_object()
                .filter(|o| o.len() == 1)
                .ok_or_else(|| format!("not a logs entry: {payload}"))?;
            let (kind, entry) = inner.iter().next().expect("one member");
            if !matches!(kind.as_str(), "tool" | "agent" | "account" | "admin") {
                return Err(format!("unknown log subject kind {kind:?}"));
            }
            let entry = entry
                .as_object()
                .ok_or_else(|| format!("not a logs entry: {entry}"))?
                .clone();
            for member in ["logs_index", "created", "type"] {
                if !entry.contains_key(member) {
                    return Err(format!("a logs entry without {member}: {payload}"));
                }
            }
            Ok(Some(LogFrame::Item {
                kind: kind.clone(),
                entry,
            }))
        }
        other => Err(format!("unknown logs frame {other:?}")),
    }
}

pub fn parse_all(text: &str) -> Result<Vec<LogFrame>, String> {
    let mut frames = Vec::new();
    for (n, line) in text.lines().enumerate() {
        match parse_line(line) {
            Ok(Some(frame)) => frames.push(frame),
            Ok(None) => {}
            Err(e) => return Err(format!("line {}: {e}", n + 1)),
        }
    }
    Ok(frames)
}

/// `sha256:` and the hex SHA-256 of the value's canonical JSON.
pub fn digest(value: &Value) -> Result<String, String> {
    let bytes = canonical::bytes(value).map_err(|e| e.to_string())?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
}

/// The `of` member of a logs request, checked to name a tool, with the
/// kind tag removed: the tool's reference, `{"template":…,"owner":…}`.
pub fn tool_of(body: &Value) -> Result<Value, String> {
    let of = body
        .get("of")
        .and_then(Value::as_object)
        .ok_or("the logs body needs \"of\" naming a tool")?;
    if of.get("type").and_then(Value::as_str) != Some("tool") {
        return Err("only tool logs are recorded: \"of\".\"type\" must be \"tool\"".into());
    }
    let mut tool = of.clone();
    tool.remove("type");
    if !tool.contains_key("template") || !tool.contains_key("owner") {
        return Err("a tool is named by \"template\" and \"owner\"".into());
    }
    Ok(Value::Object(tool))
}

/// A stable key for a tool reference.
pub fn tool_key(tool: &Value) -> Result<String, String> {
    Ok(
        String::from_utf8(canonical::bytes(tool).map_err(|e| e.to_string())?)
            .expect("json is utf-8"),
    )
}

/// Members of a tool log entry that can carry content, by entry type.
fn content_members(kind: &str) -> &'static [&'static str] {
    match kind {
        "call" => &["arguments"],
        "call_result" | "read_result" => &["result"],
        "call_error" | "read_error" | "error" => &["error"],
        "read" => &["uri"],
        "notification" => &["notification"],
        "command" => &["request"],
        _ => &[
            "arguments",
            "result",
            "error",
            "uri",
            "notification",
            "request",
            "text",
            "content",
        ],
    }
}

/// The members kept as they are: who, what, and where in the log.
const KEPT: &[&str] = &[
    "logs_index",
    "created",
    "type",
    "caller",
    "name",
    "call",
    "read",
    "to",
    "path",
    "allowed",
    "identity",
    "cause",
    "reason",
    "interrupted",
];

/// What a ledger record says of one tool log entry.
#[derive(Debug, Clone)]
pub struct LogRecordData {
    pub data: Value,
    pub logs_index: u64,
    pub entry_type: String,
}

/// Build the record data for one tool log entry.
pub fn record_data(
    tool: &Value,
    entry: &Map<String, Value>,
    include_content: bool,
) -> Result<LogRecordData, String> {
    let logs_index = entry
        .get("logs_index")
        .and_then(Value::as_u64)
        .ok_or("logs_index is not a number")?;
    let entry_type = entry
        .get("type")
        .and_then(Value::as_str)
        .ok_or("type is not a string")?
        .to_string();
    let mut kept = Map::new();
    let mut digests = Map::new();
    let mut omitted = Vec::new();
    let content = content_members(&entry_type);
    for (member, value) in entry {
        if content.contains(&member.as_str()) {
            digests.insert(member.clone(), json!(digest(value)?));
            if include_content {
                kept.insert(member.clone(), value.clone());
            } else {
                omitted.push(member.clone());
            }
        } else if KEPT.contains(&member.as_str()) {
            kept.insert(member.clone(), value.clone());
        } else {
            // An unknown member may carry content: treat it as content.
            digests.insert(member.clone(), json!(digest(value)?));
            if include_content {
                kept.insert(member.clone(), value.clone());
            } else {
                omitted.push(member.clone());
            }
        }
    }
    Ok(LogRecordData {
        data: json!({
            "tool": tool,
            "entry": kept,
            "entry_sha256": digest(&Value::Object(entry.clone()))?,
            "content_sha256": digests,
            "content_included": include_content,
            "content_omitted": omitted,
        }),
        logs_index,
        entry_type,
    })
}

/// The type suffix of a log record: `tool_log.call` and so on.
pub fn type_suffix(entry_type: &str) -> String {
    let safe: String = entry_type
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("tool_log.{safe}")
}
