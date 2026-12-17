//! A ledger file open for appending: the one place records are written,
//! shared by the CLI and the tool server.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;

use crate::chain::Record;
use crate::keys;
use crate::recorder::Recorder;
use crate::verify;

/// Now, as records carry it: RFC 3339 UTC to the millisecond.
pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Whether `name` may name a ledger: letters, digits, `-`, `_` or `.`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// A ledger open for appending.
pub struct Sink {
    pub path: PathBuf,
    pub recorder: Recorder,
    /// Records written since it was opened, the genesis of a new ledger included.
    pub written: usize,
}

impl Sink {
    /// Append records, each one line, and sync the file.
    pub fn append(&mut self, records: Vec<Record>) -> Result<(), String> {
        if records.is_empty() {
            return Ok(());
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        for record in &records {
            let line = serde_json::to_string(record).map_err(|e| e.to_string())?;
            writeln!(file, "{line}").map_err(|e| e.to_string())?;
        }
        file.sync_data().map_err(|e| e.to_string())?;
        self.written += records.len();
        Ok(())
    }
}

/// Open `ledger` for appending with `key`: a new ledger is begun with
/// its genesis (`name` required); an existing one must verify under the
/// key's public half before anything is appended.
pub fn open(
    ledger: &Path,
    key: SigningKey,
    name: Option<String>,
    daemon_label: Option<&str>,
) -> Result<Sink, String> {
    let existing = if ledger.exists() {
        fs::read_to_string(ledger).map_err(|e| e.to_string())?
    } else {
        String::new()
    };
    if existing.trim().is_empty() {
        let name = name.ok_or("--name is required to create a ledger")?;
        if !valid_name(&name) {
            return Err("--name: use letters, digits, '-', '_' or '.'".into());
        }
        let (recorder, genesis) = Recorder::create(&name, key, &now(), daemon_label)?;
        let mut sink = Sink {
            path: ledger.into(),
            recorder,
            written: 0,
        };
        sink.append(vec![genesis])?;
        Ok(sink)
    } else {
        let records = verify::read_jsonl(&existing)
            .map_err(|e| format!("the existing ledger does not read: {e}"))?;
        let report = verify::verify(&records, Some(&keys::public_b64(&key.verifying_key())))
            .map_err(|e| format!("the existing ledger does not verify, not appending: {e}"))?;
        if let Some(name) = name
            && name != report.ledger
        {
            return Err(format!(
                "--name {name} is not the ledger's name {}",
                report.ledger
            ));
        }
        let recorder = Recorder::resume(&report.ledger, key, &records)?;
        Ok(Sink {
            path: ledger.into(),
            recorder,
            written: 0,
        })
    }
}
