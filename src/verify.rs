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

#[derive(Debug, Clone)]
pub struct Report {
    pub records: usize,
    pub ledger: String,
    pub public_key: String,
    pub key_id: String,
    /// Hash of the last record: publish it to detect a truncated tail.
    pub head: String,
    pub edges: BTreeMap<u64, EdgeState>,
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
        let record: Record = serde_json::from_str(line)
            .map_err(|e| VerifyError { line: Some(n + 1), reason: format!("not a ledger record: {e}") })?;
        records.push(record);
    }
    Ok(records)
}

fn fail(index: usize, reason: impl Into<String>) -> VerifyError {
    VerifyError { line: Some(index + 1), reason: reason.into() }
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
        return Err(VerifyError { line: None, reason: "the ledger is empty".into() });
    }
    let mut warnings = Vec::new();
    let mut state = State::default();
    let mut prev = GENESIS_PREV.to_string();
    let mut ledger = String::new();
    let mut listed = 0;
    let mut key_id = String::new();

    for (index, record) in records.iter().enumerate() {
        if record.specversion != "1.0" {
            return Err(fail(index, format!("specversion {} is not 1.0", record.specversion)));
        }
        if record.ledgerseq != index as u64 {
            return Err(fail(index, format!("ledgerseq {} where {index} was expected: a record is missing, repeated or out of order", record.ledgerseq)));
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
            return Err(fail(index, format!("ledgerprev {} does not match the previous record's hash {prev}", record.ledgerprev)));
        }

        let signature = record.ledgersig.as_ref().ok_or_else(|| fail(index, "unsigned"))?;
        if signature.alg != keys::ALG {
            return Err(fail(index, format!("signature alg {} is not {}", signature.alg, keys::ALG)));
        }
        let public = keys::parse_public(&signature.key).map_err(|e| fail(index, e))?;
        if index == 0 {
            state.public_key = signature.key.clone();
            key_id = keys::key_id(&public);
            if let Some(trusted) = trusted {
                let trusted_key = keys::parse_public(trusted).map_err(|e| VerifyError { line: None, reason: e })?;
                if trusted_key != public {
                    return Err(fail(0, "the ledger is signed by a key other than the trusted one"));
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
            return Err(fail(index, "signature does not verify: the record was altered"));
        }

        check_standing(index, record, &mut state, &mut warnings)?;
        if record.kind == format!("{}listed", chain::TYPE_PREFIX) {
            listed += 1;
        }
        prev = chain::record_hash(record).map_err(|e| fail(index, e))?;
    }

    Ok(Report { records: records.len(), ledger, public_key: state.public_key, key_id, head: prev, edges: state.edges, warnings, listed })
}

fn check_standing(index: usize, record: &Record, state: &mut State, warnings: &mut Vec<String>) -> Result<(), VerifyError> {
    let suffix = record.kind.strip_prefix(chain::TYPE_PREFIX).unwrap_or("");
    if !suffix.starts_with("edge.") {
        return match suffix {
            "genesis" | "listed" | "closed" => Ok(()),
            _ => Err(fail(index, format!("unknown record type {}", record.kind))),
        };
    }
    let standing = standing_of(record).ok_or_else(|| fail(index, "an edge record without a standing"))?;
    let expected = match standing {
        Standing::Current => "edge.observed",
        Standing::Superseded => "edge.superseded",
        Standing::Revoked => "edge.revoked",
        Standing::Absent => "edge.absent",
    };
    if suffix != expected {
        return Err(fail(index, format!("type {} does not match standing {}", record.kind, standing.as_str())));
    }
    let event = edge_of(record).ok_or_else(|| fail(index, "an edge record without its edge"))?;
    if record.subject.as_deref() != Some(format!("edge:{}", event.id).as_str()) {
        return Err(fail(index, "subject does not name the edge"));
    }
    let known = state.edges.get(&event.id).cloned();
    let supersedes = record.data.get("supersedes").and_then(Value::as_str);
    let anomaly = record.data.get("anomaly").and_then(Value::as_str);

    match (standing, &known) {
        (Standing::Current, Some(_)) => return Err(fail(index, format!("edge {} observed as new, but the ledger already has it", event.id))),
        (Standing::Current, None) => {}
        (Standing::Superseded, None) => {
            // A `changed` for an edge the ledger never saw listed: allowed
            // only when the record supersedes nothing.
            if supersedes.is_some() {
                return Err(fail(index, format!("edge {} supersedes a record, but the ledger has none for it", event.id)));
            }
        }
        (Standing::Superseded, Some(known)) => {
            if supersedes != Some(known.record_id.as_str()) {
                return Err(fail(index, format!("edge {} supersedes {:?}, not its latest record {}", event.id, supersedes, known.record_id)));
            }
            if event.count < known.event.count {
                if anomaly == Some("count_decreased") {
                    warnings.push(format!("line {}: edge {} count fell from {} to {}", index + 1, event.id, known.event.count, event.count));
                } else {
                    return Err(fail(index, format!("edge {} count fell from {} to {}, unmarked", event.id, known.event.count, event.count)));
                }
            }
            if (event.sender != known.event.sender || event.receiver != known.event.receiver) && anomaly != Some("parties_changed") {
                return Err(fail(index, format!("edge {} changed its parties, unmarked", event.id)));
            }
            if anomaly == Some("parties_changed") {
                warnings.push(format!("line {}: edge {} changed its parties", index + 1, event.id));
            }
        }
        (Standing::Revoked | Standing::Absent, known) => {
            if known.as_ref().is_some_and(|k| !k.live) {
                return Err(fail(index, format!("edge {} is {} again, but it was already gone", event.id, standing.as_str())));
            }
            if let Some(known) = known
                && supersedes != Some(known.record_id.as_str())
            {
                return Err(fail(index, format!("edge {} {} does not name its latest record {}", event.id, standing.as_str(), known.record_id)));
            }
        }
    }
    let live = !matches!(standing, Standing::Revoked | Standing::Absent);
    state.edges.insert(event.id, EdgeState { event, record_id: record.id.clone(), standing, live });
    Ok(())
}

/// The state a ledger leaves, for resuming it. Does not check signatures
/// against a trusted key, but does check them.
pub fn replay(records: &[Record]) -> Result<State, VerifyError> {
    let report = verify(records, None)?;
    Ok(State { public_key: report.public_key, edges: report.edges })
}
