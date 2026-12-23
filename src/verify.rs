//! Verifying a ledger offline.
//!
//! Verification needs only the ledger file and, optionally, the public
//! key the verifier trusts. It checks, for every record in order:
//!
//! 1. it is a CloudEvents 1.0 event of this ledger (`source`, `id`);
//! 2. `ledgerseq` is the next number, from 0;
//! 3. `ledgerprev` is the hash of the record before it (genesis for 0);
//! 4. `ledgersig` is an Ed25519 signature over the record's content by
//!    the key it names, and that key is the ledger's one key (and the
//!    trusted key, when one is given);
//! 5. what it says of its edge follows from what the ledger said before:
//!    a `superseded` record names the record it supersedes and does not
//!    lower the count; a `revoked` or `absent` record names a live edge.
//!
//! Then it reports each edge's standing at the end of the ledger.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::Value;

use crate::chain::{self, GENESIS_PREV, Record, Standing};
use crate::frames::DivergeEvent;
use crate::keys;

#[derive(Debug, Clone)]
pub struct EdgeState {
    pub event: DivergeEvent,
    pub record_id: String,
    pub standing: Standing,
    /// Still in the daemon's graph, as far as the ledger saw.
    pub live: bool,
}

#[derive(Debug, Clone, Default)]
pub struct State {
    pub public_key: String,
    pub edges: BTreeMap<u64, EdgeState>,
    /// Per tool (canonical reference): entries recorded, by logs_index.
    pub logs: BTreeMap<String, BTreeMap<u64, crate::recorder::LoggedEntry>>,
    /// Tool log records, paired with their calls, in ledger order.
    pub tool_calls: Vec<ToolCall>,
}

/// One tool call or read recorded from a tool's log, with its answer.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ToolCall {
    pub record: String,
    pub tool: Value,
    pub logs_index: u64,
    /// "call" or "read".
    pub ask: String,
    /// What was called: the tool's name for it, or the resource URI
    /// (its digest when the URI was not recorded).
    pub what: Value,
    /// Who asked, as the daemon attested it.
    pub caller: Value,
    /// When the daemon kept the ask.
    pub called_at: Value,
    /// The answer's type: call_result, call_error, call_interrupted, or
    /// the read equivalents; none while unanswered in this ledger.
    pub answer: Option<String>,
    pub answered_at: Option<Value>,
    pub answer_record: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyError {
    /// The line (1-based) the failure is at, where it is one record's.
    pub line: Option<usize>,
    pub reason: String,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "line {line}: {}", self.reason),
            None => write!(f, "{}", self.reason),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct ActionLine {
    pub record: String,
    pub resource: String,
    pub action: String,
    pub participant: String,
    pub participant_id: String,
    pub consent: String,
    pub at: String,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub records: usize,
    pub ledger: String,
    pub public_key: String,
    pub key_id: String,
    /// Hash of the last record: publish it to detect a truncated tail.
    pub head: String,
    pub edges: BTreeMap<u64, EdgeState>,
    pub tool_calls: Vec<ToolCall>,
    pub actions: Vec<ActionLine>,
    pub warnings: Vec<String>,
    pub listed: usize,
}

/// Read the records of a JSONL ledger, one per non-blank line.
pub fn read_jsonl(text: &str) -> Result<Vec<Record>, VerifyError> {
    let mut records = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record: Record = serde_json::from_str(line).map_err(|e| VerifyError {
            line: Some(n + 1),
            reason: format!("not a ledger record: {e}"),
        })?;
        records.push(record);
    }
    Ok(records)
}

fn fail(index: usize, reason: impl Into<String>) -> VerifyError {
    VerifyError {
        line: Some(index + 1),
        reason: reason.into(),
    }
}

fn standing_of(record: &Record) -> Option<Standing> {
    serde_json::from_value(record.data.get("standing")?.clone()).ok()
}

fn edge_of(record: &Record) -> Option<DivergeEvent> {
    serde_json::from_value(record.data.get("edge")?.clone()).ok()
}

/// Check the chain, the signatures and the standings.
/// `trusted` is the base64 public key the verifier trusts, if any.
pub fn verify(records: &[Record], trusted: Option<&str>) -> Result<Report, VerifyError> {
    if records.is_empty() {
        return Err(VerifyError {
            line: None,
            reason: "the ledger is empty".into(),
        });
    }
    let mut warnings = Vec::new();
    let mut state = State::default();
    let mut prev = GENESIS_PREV.to_string();
    let mut ledger = String::new();
    let mut listed = 0;
    let mut key_id = String::new();

    for (index, record) in records.iter().enumerate() {
        if record.specversion != "1.0" {
            return Err(fail(
                index,
                format!("specversion {} is not 1.0", record.specversion),
            ));
        }
        if record.ledgerseq != index as u64 {
            return Err(fail(
                index,
                format!(
                    "ledgerseq {} where {index} was expected: a record is missing, repeated or out of order",
                    record.ledgerseq
                ),
            ));
        }
        if index == 0 {
            ledger = record
                .data
                .get("ledger")
                .and_then(Value::as_str)
                .ok_or_else(|| fail(0, "the first record is not a genesis naming the ledger"))?
                .to_string();
            if record.kind != format!("{}genesis", chain::TYPE_PREFIX) {
                return Err(fail(0, "the first record is not a genesis"));
            }
        } else if record.kind == format!("{}genesis", chain::TYPE_PREFIX) {
            return Err(fail(index, "a second genesis"));
        }
        if record.source != chain::source_for(&ledger) || record.id != format!("{ledger}-{index}") {
            return Err(fail(index, "source or id is not this ledger's"));
        }
        if record.ledgerprev != prev {
            return Err(fail(
                index,
                format!(
                    "ledgerprev {} does not match the previous record's hash {prev}",
                    record.ledgerprev
                ),
            ));
        }

        let signature = record
            .ledgersig
            .as_ref()
            .ok_or_else(|| fail(index, "unsigned"))?;
        if signature.alg != keys::ALG {
            return Err(fail(
                index,
                format!("signature alg {} is not {}", signature.alg, keys::ALG),
            ));
        }
        let public = keys::parse_public(&signature.key).map_err(|e| fail(index, e))?;
        if index == 0 {
            state.public_key = signature.key.clone();
            key_id = keys::key_id(&public);
            if let Some(trusted) = trusted {
                let trusted_key = keys::parse_public(trusted).map_err(|e| VerifyError {
                    line: None,
                    reason: e,
                })?;
                if trusted_key != public {
                    return Err(fail(
                        0,
                        "the ledger is signed by a key other than the trusted one",
                    ));
                }
            } else {
                warnings.push(format!(
                    "no trusted key given: the signatures are consistent with key {} carried in the ledger, which proves integrity, not who wrote it",
                    key_id
                ));
            }
        } else if signature.key != state.public_key {
            return Err(fail(index, "signed by a different key than the genesis"));
        }
        if signature.kid != keys::key_id(&public) {
            return Err(fail(index, "kid does not match the key"));
        }
        let content = chain::content_bytes(record).map_err(|e| fail(index, e))?;
        if !keys::verify(&public, &content, &signature.sig) {
            return Err(fail(
                index,
                "signature does not verify: the record was altered",
            ));
        }

        check_standing(index, record, &mut state, &mut warnings)?;
        if record.kind == format!("{}listed", chain::TYPE_PREFIX) {
            listed += 1;
        }
        prev = chain::record_hash(record).map_err(|e| fail(index, e))?;
    }

    Ok(Report {
        records: records.len(),
        ledger,
        public_key: state.public_key,
        key_id,
        head: prev,
        edges: state.edges,
        tool_calls: state.tool_calls,
        actions: actions_of(records),
        warnings,
        listed,
    })
}

/// The action records, in the order the chain holds them: what people and
/// agents did, as opposed to what the daemon saw.
fn actions_of(records: &[Record]) -> Vec<ActionLine> {
    let kind = format!("{}action", chain::TYPE_PREFIX);
    records
        .iter()
        .filter(|record| record.kind == kind)
        .map(|record| ActionLine {
            record: record.id.clone(),
            resource: record.subject.clone().unwrap_or_default(),
            action: record
                .data
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            participant: record
                .data
                .get("participant")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            participant_id: record
                .data
                .get("participantId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            consent: record
                .data
                .get("consentBasis")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            at: record.time.clone(),
        })
        .collect()
}

fn check_standing(
    index: usize,
    record: &Record,
    state: &mut State,
    warnings: &mut Vec<String>,
) -> Result<(), VerifyError> {
    let suffix = record.kind.strip_prefix(chain::TYPE_PREFIX).unwrap_or("");
    if suffix.starts_with("tool_log.") {
        return check_tool_log(index, record, suffix, state, warnings);
    }
    if suffix == "action" {
        for field in ["action", "participant", "participantId", "consentBasis"] {
            if record.data.get(field).and_then(Value::as_str).is_none() {
                return Err(fail(index, format!("an action record without {field}")));
            }
        }
        if record.subject.is_none() {
            return Err(fail(index, "an action record without the resource it names"));
        }
        return Ok(());
    }
    if !suffix.starts_with("edge.") {
        return match suffix {
            "genesis" | "listed" | "closed" => Ok(()),
            _ => Err(fail(index, format!("unknown record type {}", record.kind))),
        };
    }
    let standing =
        standing_of(record).ok_or_else(|| fail(index, "an edge record without a standing"))?;
    let expected = match standing {
        Standing::Current => "edge.observed",
        Standing::Superseded => "edge.superseded",
        Standing::Revoked => "edge.revoked",
        Standing::Absent => "edge.absent",
    };
    if suffix != expected {
        return Err(fail(
            index,
            format!(
                "type {} does not match standing {}",
                record.kind,
                standing.as_str()
            ),
        ));
    }
    let event = edge_of(record).ok_or_else(|| fail(index, "an edge record without its edge"))?;
    if record.subject.as_deref() != Some(format!("edge:{}", event.id).as_str()) {
        return Err(fail(index, "subject does not name the edge"));
    }
    let known = state.edges.get(&event.id).cloned();
    let supersedes = record.data.get("supersedes").and_then(Value::as_str);
    let anomaly = record.data.get("anomaly").and_then(Value::as_str);

    match (standing, &known) {
        (Standing::Current, Some(_)) => {
            return Err(fail(
                index,
                format!(
                    "edge {} observed as new, but the ledger already has it",
                    event.id
                ),
            ));
        }
        (Standing::Current, None) => {}
        (Standing::Superseded, None) => {
            // A `changed` for an edge the ledger never saw listed: allowed
            // only when the record supersedes nothing.
            if supersedes.is_some() {
                return Err(fail(
                    index,
                    format!(
                        "edge {} supersedes a record, but the ledger has none for it",
                        event.id
                    ),
                ));
            }
        }
        (Standing::Superseded, Some(known)) => {
            if supersedes != Some(known.record_id.as_str()) {
                return Err(fail(
                    index,
                    format!(
                        "edge {} supersedes {:?}, not its latest record {}",
                        event.id, supersedes, known.record_id
                    ),
                ));
            }
            if event.count < known.event.count {
                if anomaly == Some("count_decreased") {
                    warnings.push(format!(
                        "line {}: edge {} count fell from {} to {}",
                        index + 1,
                        event.id,
                        known.event.count,
                        event.count
                    ));
                } else {
                    return Err(fail(
                        index,
                        format!(
                            "edge {} count fell from {} to {}, unmarked",
                            event.id, known.event.count, event.count
                        ),
                    ));
                }
            }
            if (event.sender != known.event.sender || event.receiver != known.event.receiver)
                && anomaly != Some("parties_changed")
            {
                return Err(fail(
                    index,
                    format!("edge {} changed its parties, unmarked", event.id),
                ));
            }
            if anomaly == Some("parties_changed") {
                warnings.push(format!(
                    "line {}: edge {} changed its parties",
                    index + 1,
                    event.id
                ));
            }
        }
        (Standing::Revoked | Standing::Absent, known) => {
            if known.as_ref().is_some_and(|k| !k.live) {
                return Err(fail(
                    index,
                    format!(
                        "edge {} is {} again, but it was already gone",
                        event.id,
                        standing.as_str()
                    ),
                ));
            }
            if let Some(known) = known
                && supersedes != Some(known.record_id.as_str())
            {
                return Err(fail(
                    index,
                    format!(
                        "edge {} {} does not name its latest record {}",
                        event.id,
                        standing.as_str(),
                        known.record_id
                    ),
                ));
            }
        }
    }
    let live = !matches!(standing, Standing::Revoked | Standing::Absent);
    state.edges.insert(
        event.id,
        EdgeState {
            event,
            record_id: record.id.clone(),
            standing,
            live,
        },
    );
    Ok(())
}

/// The state a ledger leaves, for resuming it. Does not check signatures
/// against a trusted key, but does check them.
pub fn replay(records: &[Record]) -> Result<State, VerifyError> {
    let report = verify(records, None)?;
    let recorded = logs_state(records)?;
    Ok(State {
        public_key: report.public_key,
        edges: report.edges,
        logs: recorded,
        tool_calls: report.tool_calls,
    })
}

fn check_tool_log(
    index: usize,
    record: &Record,
    suffix: &str,
    state: &mut State,
    warnings: &mut Vec<String>,
) -> Result<(), VerifyError> {
    use crate::logs;
    let d = &record.data;
    let tool = d
        .get("tool")
        .filter(|t| t.is_object())
        .ok_or_else(|| fail(index, "a tool log record without its tool"))?;
    let entry = d
        .get("entry")
        .and_then(Value::as_object)
        .ok_or_else(|| fail(index, "a tool log record without its entry"))?;
    let logs_index = entry
        .get("logs_index")
        .and_then(Value::as_u64)
        .ok_or_else(|| fail(index, "a tool log entry without logs_index"))?;
    let entry_type = entry
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| fail(index, "a tool log entry without type"))?
        .to_string();
    if suffix != logs::type_suffix(&entry_type) {
        return Err(fail(
            index,
            format!(
                "type {} does not match entry type {entry_type}",
                record.kind
            ),
        ));
    }
    let key = logs::tool_key(tool).map_err(|e| fail(index, e))?;
    let key_digest = {
        use sha2::{Digest as _, Sha256};
        hex::encode(&Sha256::digest(key.as_bytes())[..8])
    };
    if record.subject.as_deref() != Some(format!("tool-log:{key_digest}:{logs_index}").as_str()) {
        return Err(fail(index, "subject does not name the tool log entry"));
    }
    let digest = d
        .get("entry_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| fail(index, "a tool log record without entry_sha256"))?
        .to_string();
    let included = d
        .get("content_included")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let digests = d
        .get("content_sha256")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    // Where content is recorded, it must match its digest; where it is
    // not, it must be absent.
    for (member, want) in &digests {
        match entry.get(member) {
            Some(value) => {
                if !included {
                    return Err(fail(
                        index,
                        format!(
                            "content member {member} present although content_included is false"
                        ),
                    ));
                }
                if logs::digest(value).map_err(|e| fail(index, e))? != want.as_str().unwrap_or("") {
                    return Err(fail(
                        index,
                        format!("content member {member} does not match its digest"),
                    ));
                }
            }
            None if included => {
                return Err(fail(
                    index,
                    format!("content_included is true but {member} is absent"),
                ));
            }
            None => {}
        }
    }
    if included
        && logs::digest(&Value::Object(entry.clone())).map_err(|e| fail(index, e))? != digest
    {
        return Err(fail(index, "the entry does not match entry_sha256"));
    }

    let seen = state.logs.entry(key.clone()).or_default();
    if let Some(prev) = seen.get(&logs_index) {
        return Err(fail(
            index,
            format!(
                "tool log entry {logs_index} is recorded twice (first in {})",
                prev.record_id
            ),
        ));
    }
    if let Some((&last, _)) = seen.iter().next_back()
        && logs_index < last
    {
        warnings.push(format!(
            "line {}: tool log entry {logs_index} recorded after entry {last}: read out of order",
            index + 1
        ));
    }
    seen.insert(
        logs_index,
        crate::recorder::LoggedEntry {
            entry_sha256: digest,
            record_id: record.id.clone(),
        },
    );

    let created = entry.get("created").cloned().unwrap_or(Value::Null);
    match entry_type.as_str() {
        "call" | "read" => state.tool_calls.push(ToolCall {
            record: record.id.clone(),
            tool: tool.clone(),
            logs_index,
            ask: entry_type.clone(),
            what: entry
                .get("name")
                .cloned()
                .or_else(|| entry.get("uri").cloned())
                .or_else(|| digests.get("uri").cloned())
                .unwrap_or(Value::Null),
            caller: entry.get("caller").cloned().unwrap_or(Value::Null),
            called_at: created,
            answer: None,
            answered_at: None,
            answer_record: None,
        }),
        t if t.starts_with("call_") || t.starts_with("read_") => {
            let ask_kind = if t.starts_with("call_") {
                "call"
            } else {
                "read"
            };
            let ask_index = entry.get(ask_kind).and_then(Value::as_u64);
            let found = ask_index.and_then(|i| {
                state.tool_calls.iter_mut().find(|c| {
                    c.logs_index == i
                        && c.ask == ask_kind
                        && logs::tool_key(&c.tool).ok().as_deref() == Some(key.as_str())
                })
            });
            match found {
                Some(call) if call.answer.is_none() => {
                    call.answer = Some(entry_type.clone());
                    call.answered_at = Some(created);
                    call.answer_record = Some(record.id.clone());
                }
                Some(call) => return Err(fail(index, format!("{ask_kind} {} is answered twice ({}, then {entry_type})", call.logs_index, call.answer.clone().unwrap_or_default()))),
                None => warnings.push(format!("line {}: {entry_type} answers {ask_kind} {ask_index:?}, which this ledger does not hold", index + 1)),
            }
        }
        _ => {}
    }
    Ok(())
}

/// The recorded log entries of a verified ledger, for resuming it.
fn logs_state(
    records: &[Record],
) -> Result<BTreeMap<String, BTreeMap<u64, crate::recorder::LoggedEntry>>, VerifyError> {
    let mut logs: BTreeMap<String, BTreeMap<u64, crate::recorder::LoggedEntry>> = BTreeMap::new();
    for record in records {
        if !record
            .kind
            .starts_with(&format!("{}tool_log.", chain::TYPE_PREFIX))
        {
            continue;
        }
        let Some(tool) = record.data.get("tool") else {
            continue;
        };
        let key = crate::logs::tool_key(tool).map_err(|e| VerifyError {
            line: None,
            reason: e,
        })?;
        let idx = record.data["entry"]["logs_index"].as_u64().unwrap_or(0);
        let digest = record.data["entry_sha256"]
            .as_str()
            .unwrap_or("")
            .to_string();
        logs.entry(key).or_default().insert(
            idx,
            crate::recorder::LoggedEntry {
                entry_sha256: digest,
                record_id: record.id.clone(),
            },
        );
    }
    Ok(logs)
}

/// A report as `verify --json` prints it, and the tool server's `verify`
/// answers: `trusted_key_checked` says whether a trusted key was given.
pub fn report_json(report: &Report, trusted_key_checked: bool) -> serde_json::Value {
    let edges: Vec<_> = report
        .edges
        .iter()
        .map(|(id, e)| serde_json::json!({"edge": id, "standing": e.standing, "live": e.live, "count": e.event.count, "record": e.record_id}))
        .collect();
    serde_json::json!({
        "verified": true,
        "ledger": report.ledger,
        "records": report.records,
        "key_id": report.key_id,
        "public_key": report.public_key,
        "trusted_key_checked": trusted_key_checked,
        "head": report.head,
        "listings": report.listed,
        "edges": edges,
        "tool_calls": report.tool_calls,
        "warnings": report.warnings,
    })
}
