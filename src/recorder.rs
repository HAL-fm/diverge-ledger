//! Turning `events list` frames into ledger records.
//!
//! The recorder keeps what the ledger last said of each edge, so that a
//! frame is recorded only when it changes something:
//!
//! | daemon frame | ledger record |
//! |---|---|
//! | `added` of an edge not in the ledger | `edge.observed` (`current`) |
//! | `added` or `changed` raising a known edge's count | `edge.superseded`, naming the record it supersedes |
//! | `added` or `changed` equal to what the ledger holds | nothing |
//! | `removed` | `edge.revoked` |
//! | `listed`, and an edge the ledger holds as live was not listed | `edge.absent` for each |
//! | `listed` | `listed` |
//!
//! A count that goes *down* is recorded too, as `superseded` with
//! `anomaly: "count_decreased"`: the daemon says a count never falls, so
//! the verifier reports it.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;

use crate::chain::{self, Record, Standing};
use crate::frames::{Change, DivergeEvent, Frame};

/// One recorded tool log entry.
#[derive(Debug, Clone)]
pub struct LoggedEntry {
    pub entry_sha256: String,
    pub record_id: String,
}

/// What the ledger last said of one edge.
#[derive(Debug, Clone)]
struct Known {
    event: DivergeEvent,
    record_id: String,
    live: bool,
}

#[derive(Debug)]
pub struct Recorder {
    pub ledger: String,
    next_seq: u64,
    prev_hash: String,
    known: BTreeMap<u64, Known>,
    /// Edges listed since the last `listed`, while a listing is open.
    listing: Option<BTreeSet<u64>>,
    /// Per tool: the entries recorded, by logs_index.
    logs: BTreeMap<String, BTreeMap<u64, LoggedEntry>>,
    key: SigningKey,
}

impl Recorder {
    /// A recorder for a new ledger: its first record is the genesis.
    pub fn create(
        ledger: &str,
        key: SigningKey,
        time: &str,
        daemon: Option<&str>,
    ) -> Result<(Recorder, Record), String> {
        let mut genesis = chain::genesis(ledger, time, daemon);
        chain::sign(&mut genesis, &key)?;
        let prev_hash = chain::record_hash(&genesis)?;
        Ok((
            Recorder {
                ledger: ledger.into(),
                next_seq: 1,
                prev_hash,
                known: BTreeMap::new(),
                listing: Some(BTreeSet::new()),
                logs: BTreeMap::new(),
                key,
            },
            genesis,
        ))
    }

    /// A recorder continuing a ledger whose records were verified.
    pub fn resume(ledger: &str, key: SigningKey, records: &[Record]) -> Result<Recorder, String> {
        let state = crate::verify::replay(records).map_err(|e| e.to_string())?;
        let last = records.last().ok_or("the ledger is empty")?;
        if state.public_key != keys_public(&key) {
            return Err("the key is not the one this ledger is signed with".into());
        }
        Ok(Recorder {
            logs: state.logs,
            ledger: ledger.into(),
            next_seq: last.ledgerseq + 1,
            prev_hash: chain::record_hash(last)?,
            known: state
                .edges
                .into_iter()
                .map(|(id, e)| {
                    (
                        id,
                        Known {
                            event: e.event,
                            record_id: e.record_id,
                            live: e.live,
                        },
                    )
                })
                .collect(),
            listing: None,
            key,
        })
    }

    fn seal(&mut self, mut record: Record) -> Result<Record, String> {
        chain::sign(&mut record, &self.key)?;
        self.prev_hash = chain::record_hash(&record)?;
        self.next_seq += 1;
        Ok(record)
    }

    /// Sign one client action into the chain.
    ///
    /// This is the one record the ledger makes from something other than a
    /// daemon frame: the caller states what was done, and it is sealed like any
    /// other record, so it cannot be altered or removed without breaking the
    /// chain. `data` must carry `action`, `participant`, `participantId` and
    /// `consentBasis`; `verify` refuses an action record without them.
    pub fn append_action(
        &mut self,
        time: &str,
        resource: &str,
        data: serde_json::Value,
    ) -> Result<Record, String> {
        let record = chain::action(
            &self.ledger,
            self.next_seq,
            &self.prev_hash,
            time,
            resource,
            data,
        );
        self.seal(record)
    }

    #[allow(clippy::too_many_arguments)]
    fn edge_record(
        &mut self,
        time: &str,
        change: Option<Change>,
        standing: Standing,
        event: &DivergeEvent,
        previous_count: Option<u64>,
        supersedes: Option<String>,
        anomaly: Option<&str>,
    ) -> Result<Record, String> {
        let mut record = chain::edge(
            &self.ledger,
            self.next_seq,
            &self.prev_hash,
            time,
            change,
            standing,
            event,
            previous_count,
            supersedes.as_deref(),
        );
        if let Some(anomaly) = anomaly {
            record
                .data
                .as_object_mut()
                .expect("object")
                .insert("anomaly".into(), serde_json::json!(anomaly));
        }
        self.seal(record)
    }

    /// The records one frame adds to the ledger, possibly none.
    pub fn apply(&mut self, frame: &Frame, time: &str) -> Result<Vec<Record>, String> {
        let mut out = Vec::new();
        match frame {
            Frame::Event { change, event } => {
                if let Some(listed) = self.listing.as_mut() {
                    listed.insert(event.id);
                }
                match (change, self.known.get(&event.id).cloned()) {
                    (Change::Removed, known) => {
                        if known.as_ref().is_some_and(|k| !k.live) {
                            return Ok(out);
                        }
                        let record = self.edge_record(
                            time,
                            Some(*change),
                            Standing::Revoked,
                            event,
                            known.as_ref().map(|k| k.event.count),
                            known.as_ref().map(|k| k.record_id.clone()),
                            None,
                        )?;
                        self.known.insert(
                            event.id,
                            Known {
                                event: event.clone(),
                                record_id: record.id.clone(),
                                live: false,
                            },
                        );
                        out.push(record);
                    }
                    (_, None) => {
                        let standing = if *change == Change::Changed {
                            Standing::Superseded
                        } else {
                            Standing::Current
                        };
                        let record = self.edge_record(
                            time,
                            Some(*change),
                            standing,
                            event,
                            None,
                            None,
                            None,
                        )?;
                        self.known.insert(
                            event.id,
                            Known {
                                event: event.clone(),
                                record_id: record.id.clone(),
                                live: true,
                            },
                        );
                        out.push(record);
                    }
                    (_, Some(known)) => {
                        if known.live && known.event == *event {
                            return Ok(out);
                        }
                        let anomaly = if event.count < known.event.count {
                            Some("count_decreased")
                        } else if known.event.sender != event.sender
                            || known.event.receiver != event.receiver
                        {
                            Some("parties_changed")
                        } else {
                            None
                        };
                        let record = self.edge_record(
                            time,
                            Some(*change),
                            Standing::Superseded,
                            event,
                            Some(known.event.count),
                            Some(known.record_id.clone()),
                            anomaly,
                        )?;
                        self.known.insert(
                            event.id,
                            Known {
                                event: event.clone(),
                                record_id: record.id.clone(),
                                live: true,
                            },
                        );
                        out.push(record);
                    }
                }
            }
            Frame::Listed => {
                if let Some(listed) = self.listing.take() {
                    let missing: Vec<(u64, Known)> = self
                        .known
                        .iter()
                        .filter(|(id, k)| k.live && !listed.contains(*id))
                        .map(|(id, k)| (*id, k.clone()))
                        .collect();
                    for (id, known) in missing {
                        let record = self.edge_record(
                            time,
                            None,
                            Standing::Absent,
                            &known.event,
                            Some(known.event.count),
                            Some(known.record_id.clone()),
                            None,
                        )?;
                        self.known.insert(
                            id,
                            Known {
                                live: false,
                                record_id: record.id.clone(),
                                ..known
                            },
                        );
                        out.push(record);
                    }
                }
                let record = chain::listed(&self.ledger, self.next_seq, &self.prev_hash, time);
                out.push(self.seal(record)?);
            }
            Frame::Forbidden => {
                return Err("forbidden: the account holds no `list` grant over events".into());
            }
            Frame::Error(error) => return Err(format!("the daemon answered an error: {error}")),
        }
        Ok(out)
    }

    /// A new listing begins (a reconnect, or a snapshot taken again).
    pub fn begin_listing(&mut self) {
        self.listing = Some(BTreeSet::new());
    }

    pub fn close(&mut self, time: &str, reason: &str) -> Result<Record, String> {
        let record = chain::closed(&self.ledger, self.next_seq, &self.prev_hash, time, reason);
        self.seal(record)
    }

    pub fn head(&self) -> &str {
        &self.prev_hash
    }
}

fn keys_public(key: &SigningKey) -> String {
    crate::keys::public_b64(&key.verifying_key())
}

impl Recorder {
    /// Record tool log frames for the tool `tool` (its reference).
    /// An entry already recorded with the same digest adds nothing; one
    /// recorded with a different digest is an error, since a log entry
    /// never changes.
    pub fn apply_logs(
        &mut self,
        tool: &serde_json::Value,
        frames: &[crate::logs::LogFrame],
        include_content: bool,
        time: &str,
    ) -> Result<Vec<Record>, String> {
        let mut out = Vec::new();
        let key = crate::logs::tool_key(tool)?;
        for frame in frames {
            match frame {
                crate::logs::LogFrame::Item { kind, entry } => {
                    if kind != "tool" {
                        return Err(format!("a {kind} log entry: only tool logs are recorded"));
                    }
                    let built = crate::logs::record_data(tool, entry, include_content)?;
                    let digest = built.data["entry_sha256"]
                        .as_str()
                        .expect("digest")
                        .to_string();
                    if let Some(seen) = self.logs.get(&key).and_then(|m| m.get(&built.logs_index)) {
                        if seen.entry_sha256 == digest {
                            continue;
                        }
                        return Err(format!(
                            "tool log entry {} was recorded as {} and now reads {}: a log entry never changes",
                            built.logs_index, seen.record_id, digest
                        ));
                    }
                    let subject = format!("tool-log:{}:{}", key_digest(&key), built.logs_index);
                    let record = chain::tool_log(
                        &self.ledger,
                        self.next_seq,
                        &self.prev_hash,
                        time,
                        &built.entry_type,
                        subject,
                        built.data,
                    );
                    let record = self.seal(record)?;
                    self.logs.entry(key.clone()).or_default().insert(
                        built.logs_index,
                        LoggedEntry {
                            entry_sha256: digest,
                            record_id: record.id.clone(),
                        },
                    );
                    out.push(record);
                }
                crate::logs::LogFrame::Watch => {}
                crate::logs::LogFrame::Forbidden => {
                    return Err(
                        "forbidden: the account holds no `logs` grant over this tool".into(),
                    );
                }
                crate::logs::LogFrame::Error(e) => {
                    return Err(format!("the daemon answered an error: {e}"));
                }
            }
        }
        Ok(out)
    }
}

fn key_digest(key: &str) -> String {
    use sha2::{Digest as _, Sha256};
    hex::encode(&Sha256::digest(key.as_bytes())[..8])
}
