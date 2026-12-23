//! The ledger record: a CloudEvents 1.0 event carrying one observation of
//! one Diverge event, hash-chained and signed.
//!
//! # Record
//!
//! ```json
//! {"specversion":"1.0","id":"<ledger>-3","source":"urn:diverge-ledger:<ledger>",
//!  "type":"io.github.diverge-ledger.edge.superseded","subject":"edge:7",
//!  "time":"2026-12-15T11:00:00Z","datacontenttype":"application/json",
//!  "data":{"change":"changed","standing":"superseded","edge":{…},"previous_count":1},
//!  "ledgerseq":3,"ledgerprev":"sha256:<hex>",
//!  "ledgersig":{"alg":"Ed25519","kid":"…","key":"<base64>","sig":"<base64>"}}
//! ```
//!
//! `ledgerseq`, `ledgerprev` and `ledgersig` are CloudEvents extension
//! attributes. The `data` of an edge record carries the Diverge event as
//! the daemon reported it.
//!
//! # Hash and signature
//!
//! A record's hash is the SHA-256 of its *content*: the record without
//! `ledgersig`, in canonical JSON (compact, every object key sorted at
//! every depth — the rule Diverge hashes its template ids by). The next
//! record's `ledgerprev` is `sha256:` and that hex. The signature is
//! Ed25519 over the content bytes, so it covers the sequence number, the
//! previous hash and everything else in the record.

use diverge_sdk::shared::canonical;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::frames::{Change, DivergeEvent};
use crate::keys;

/// The hash a first record names as its previous one.
pub const GENESIS_PREV: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

pub const TYPE_PREFIX: &str = "io.github.diverge-ledger.";

/// What a record says of the edge it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// First seen: the edge as listed or added.
    Current,
    /// Seen again with its count raised: the record before it for this
    /// edge is superseded by this one.
    Superseded,
    /// The daemon removed the edge, because its sender or receiver was
    /// deleted. Every earlier record of the edge is revoked with it.
    Revoked,
    /// The edge was in the ledger, and a fresh complete listing from the
    /// daemon no longer has it (the watch was not running when it went).
    Absent,
}

impl Standing {
    pub fn as_str(self) -> &'static str {
        match self {
            Standing::Current => "current",
            Standing::Superseded => "superseded",
            Standing::Revoked => "revoked",
            Standing::Absent => "absent",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Signature {
    pub alg: String,
    pub kid: String,
    pub key: String,
    pub sig: String,
}

/// One ledger record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Record {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub time: String,
    pub datacontenttype: String,
    pub data: Value,
    pub ledgerseq: u64,
    pub ledgerprev: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledgersig: Option<Signature>,
}

/// The canonical bytes a record's hash and signature are over: the record
/// without its signature.
pub fn content_bytes(record: &Record) -> Result<Vec<u8>, String> {
    let mut unsigned = record.clone();
    unsigned.ledgersig = None;
    canonical::bytes(&unsigned).map_err(|e| e.to_string())
}

/// `sha256:` and the hex SHA-256 of the record's content.
pub fn record_hash(record: &Record) -> Result<String, String> {
    Ok(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(content_bytes(record)?))
    ))
}

pub fn source_for(ledger: &str) -> String {
    format!("urn:diverge-ledger:{ledger}")
}

/// An unsigned record at `seq`, following `prev`.
fn base(
    ledger: &str,
    seq: u64,
    prev: &str,
    kind: &str,
    subject: Option<String>,
    time: &str,
    data: Value,
) -> Record {
    Record {
        specversion: "1.0".into(),
        id: format!("{ledger}-{seq}"),
        source: source_for(ledger),
        kind: format!("{TYPE_PREFIX}{kind}"),
        subject,
        time: time.into(),
        datacontenttype: "application/json".into(),
        data,
        ledgerseq: seq,
        ledgerprev: prev.into(),
        ledgersig: None,
    }
}

/// The first record: names the ledger, the daemon it observes (a label
/// the operator chose, never required) and the Diverge version.
pub fn genesis(ledger: &str, time: &str, daemon: Option<&str>) -> Record {
    base(
        ledger,
        0,
        GENESIS_PREV,
        "genesis",
        None,
        time,
        json!({ "ledger": ledger, "daemon": daemon, "diverge": "1.0.5", "hash": "sha256-canonical-json" }),
    )
}

/// A record of one tool log entry.
pub fn tool_log(
    ledger: &str,
    seq: u64,
    prev: &str,
    time: &str,
    entry_type: &str,
    subject: String,
    data: Value,
) -> Record {
    base(
        ledger,
        seq,
        prev,
        &crate::logs::type_suffix(entry_type),
        Some(subject),
        time,
        data,
    )
}

/// A record of one observation of one edge.
#[allow(clippy::too_many_arguments)]
pub fn edge(
    ledger: &str,
    seq: u64,
    prev: &str,
    time: &str,
    change: Option<Change>,
    standing: Standing,
    event: &DivergeEvent,
    previous_count: Option<u64>,
    supersedes: Option<&str>,
) -> Record {
    let kind = match standing {
        Standing::Current => "edge.observed",
        Standing::Superseded => "edge.superseded",
        Standing::Revoked => "edge.revoked",
        Standing::Absent => "edge.absent",
    };
    let mut data = json!({ "standing": standing, "edge": event });
    let map = data.as_object_mut().expect("object");
    if let Some(change) = change {
        map.insert("change".into(), json!(change));
    }
    if let Some(previous) = previous_count {
        map.insert("previous_count".into(), json!(previous));
    }
    if let Some(id) = supersedes {
        map.insert("supersedes".into(), json!(id));
    }
    base(
        ledger,
        seq,
        prev,
        kind,
        Some(format!("edge:{}", event.id)),
        time,
        data,
    )
}

/// A record of something a client did: a person or an agent acting through a
/// console, signed into the same chain as the daemon's edges. The daemon never
/// saw it, so it is not an edge and has no standing; it is the caller's side of
/// the story, and it is sealed like anything else.
pub fn action(
    ledger: &str,
    seq: u64,
    prev: &str,
    time: &str,
    resource: &str,
    data: Value,
) -> Record {
    base(
        ledger,
        seq,
        prev,
        "action",
        Some(resource.to_string()),
        time,
        data,
    )
}

/// The daemon said the listing is whole.
pub fn listed(ledger: &str, seq: u64, prev: &str, time: &str) -> Record {
    base(
        ledger,
        seq,
        prev,
        "listed",
        None,
        time,
        json!({ "listed": true }),
    )
}

/// The watch ended.
pub fn closed(ledger: &str, seq: u64, prev: &str, time: &str, reason: &str) -> Record {
    base(
        ledger,
        seq,
        prev,
        "closed",
        None,
        time,
        json!({ "reason": reason }),
    )
}

/// Sign a record in place.
pub fn sign(record: &mut Record, key: &ed25519_dalek::SigningKey) -> Result<(), String> {
    record.ledgersig = None;
    let bytes = content_bytes(record)?;
    let public = key.verifying_key();
    record.ledgersig = Some(Signature {
        alg: keys::ALG.into(),
        kid: keys::key_id(&public),
        key: keys::public_b64(&public),
        sig: keys::sign(key, &bytes),
    });
    Ok(())
}
