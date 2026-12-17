//! The tool's ledger: `ledger.jsonl` and `ledger.key` in the `directory`
//! argument.

use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

use super::arguments::Arguments;
use crate::keys;
use crate::sink::{self, Sink};
use crate::verify;

pub fn ledger_path(arguments: &Arguments) -> PathBuf {
    Path::new(&arguments.directory).join("ledger.jsonl")
}

pub fn key_path(arguments: &Arguments) -> PathBuf {
    Path::new(&arguments.directory).join("ledger.key")
}

/// Make the folder, and the key if there is none. Run at registration, so
/// a folder the program cannot write is the tool's start error.
pub fn prepare(arguments: &Arguments) -> Result<(), String> {
    key(arguments).map(|_| ())
}

/// The ledger's signing key: read, or made owner-only on first use.
pub fn key(arguments: &Arguments) -> Result<SigningKey, String> {
    let path = key_path(arguments);
    if path.exists() {
        return keys::load(&path);
    }
    fs::create_dir_all(&arguments.directory)
        .map_err(|e| format!("{}: {e}", arguments.directory))?;
    let key = keys::generate();
    keys::save(&key, &path)?;
    Ok(key)
}

/// The ledger, open for appending: begun with its genesis if new, checked
/// against the key if not.
pub fn open(arguments: &Arguments) -> Result<Sink, String> {
    sink::open(
        &ledger_path(arguments),
        key(arguments)?,
        Some(arguments.ledger_name.clone()),
        arguments.daemon_label.as_deref(),
    )
}

/// The ledger's text; empty when nothing was written yet.
pub fn text(arguments: &Arguments) -> Result<String, String> {
    let path = ledger_path(arguments);
    if !path.exists() {
        return Ok(String::new());
    }
    fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

/// A page of the ledger's records, as JSONL, with what a verifier needs.
pub fn read(arguments: &Arguments, offset: usize, limit: usize) -> Result<Value, String> {
    let key = key(arguments)?;
    let text = text(arguments)?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let page: Vec<&str> = lines.iter().skip(offset).take(limit).copied().collect();
    let mut jsonl = page.join("\n");
    if !jsonl.is_empty() {
        jsonl.push('\n');
    }
    Ok(json!({
        "ledger": arguments.ledger_name,
        "public_key": keys::public_b64(&key.verifying_key()),
        "key_id": keys::key_id(&key.verifying_key()),
        "records": lines.len(),
        "offset": offset,
        "returned": page.len(),
        "jsonl": jsonl,
    }))
}

/// Verify the tool's own ledger under its own key.
pub fn verify_own(arguments: &Arguments) -> Result<Value, String> {
    let key = key(arguments)?;
    let text = text(arguments)?;
    if text.trim().is_empty() {
        return Err("the ledger is empty: nothing has been exported yet".into());
    }
    verify_text(&text, Some(&keys::public_b64(&key.verifying_key())))
}

/// Verify ledger text. A ledger that does not verify is an answer, not a
/// failure: `{"verified": false, "error": …}`.
pub fn verify_text(text: &str, trusted: Option<&str>) -> Result<Value, String> {
    let records = match verify::read_jsonl(text) {
        Ok(records) => records,
        Err(e) => return Ok(json!({"verified": false, "error": e.to_string()})),
    };
    Ok(match verify::verify(&records, trusted) {
        Ok(report) => verify::report_json(&report, trusted.is_some()),
        Err(e) => json!({"verified": false, "error": e.to_string()}),
    })
}
