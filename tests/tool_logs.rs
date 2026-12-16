//! Tool logs in the ledger, over fixture logs frames.

use std::process::Command;

use diverge_ledger::chain::Record;
use diverge_ledger::logs::{self, LogFrame};
use diverge_ledger::recorder::Recorder;
use diverge_ledger::{keys, verify};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

fn fixture(name: &str) -> Vec<LogFrame> {
    let text = std::fs::read_to_string(format!("tests/fixtures/{name}")).unwrap();
    logs::parse_all(&text).unwrap()
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn tool() -> Value {
    json!({"template": "bb22", "owner": "template"})
}

/// Events first, then tool log 1, then tool log 2 (overlapping).
fn build(include_content: bool) -> Vec<Record> {
    let (mut recorder, genesis) =
        Recorder::create("demo", key(), "2026-12-15T11:00:00Z", None).unwrap();
    let mut records = vec![genesis];
    let events = diverge_ledger::frames::parse_all(
        &std::fs::read_to_string("tests/fixtures/watch-2.jsonl").unwrap(),
    )
    .unwrap();
    for f in events {
        records.extend(recorder.apply(&f, "2026-12-15T11:00:01Z").unwrap());
    }
    records.extend(
        recorder
            .apply_logs(
                &tool(),
                &fixture("tool-log-1.jsonl"),
                include_content,
                "2026-12-15T11:00:02Z",
            )
            .unwrap(),
    );
    records.extend(
        recorder
            .apply_logs(
                &tool(),
                &fixture("tool-log-2.jsonl"),
                include_content,
                "2026-12-15T11:00:03Z",
            )
            .unwrap(),
    );
    records
}

fn log_records(records: &[Record]) -> Vec<&Record> {
    records
        .iter()
        .filter(|r| r.kind.contains(".tool_log."))
        .collect()
}

#[test]
fn log_frames_parse_as_the_cli_prints_them() {
    let frames = fixture("tool-log-1.jsonl");
    assert_eq!(frames.len(), 9);
    assert_eq!(frames[8], LogFrame::Watch);
    assert!(logs::parse_line("{\"item\":{\"tool\":{\"type\":\"call\"}}}").is_err());
    assert!(logs::parse_line("\"listed\"").is_err());
}

#[test]
fn tool_logs_join_the_same_chain_and_verify() {
    let records = build(false);
    assert_eq!(log_records(&records).len(), 10);
    assert_eq!(
        log_records(&records)[2].kind,
        "io.github.diverge-ledger.tool_log.call"
    );
    let report = verify::verify(&records, Some(&keys::public_b64(&key().verifying_key()))).unwrap();
    assert_eq!(report.edges.len(), 4);
    assert_eq!(report.tool_calls.len(), 3);
    let call = &report.tool_calls[0];
    assert_eq!(call.what, "remember");
    assert_eq!(call.caller["name"], "writer");
    assert_eq!(call.called_at, "2026-12-15T10:00:00.100000Z");
    assert_eq!(call.answer.as_deref(), Some("call_result"));
    assert_eq!(
        call.answered_at.as_ref().unwrap(),
        "2026-12-15T10:00:00.250000Z"
    );
    assert_eq!(report.tool_calls[1].answer.as_deref(), Some("read_error"));
    assert_eq!(
        report.tool_calls[2].answer.as_deref(),
        Some("call_interrupted")
    );
}

#[test]
fn overlapping_reads_record_each_entry_once() {
    let records = build(false);
    let indexes: Vec<u64> = log_records(&records)
        .iter()
        .map(|r| r.data["entry"]["logs_index"].as_u64().unwrap())
        .collect();
    assert_eq!(indexes, (1..=10).collect::<Vec<_>>());
}

#[test]
fn content_is_left_out_by_default_and_digests_kept() {
    let records = build(false);
    let text: String = records
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect();
    for secret in [
        "SECRET-NOTE",
        "SECRET-RESULT",
        "SECRET-URI",
        "SECRET-ERROR",
        "SECRET-QUERY",
    ] {
        assert!(!text.contains(secret), "{secret} leaked");
    }
    let call = log_records(&records)[2];
    assert!(call.data["entry"].get("arguments").is_none());
    assert!(
        call.data["content_sha256"]["arguments"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    assert_eq!(call.data["content_omitted"], json!(["arguments"]));
    assert_eq!(call.data["entry"]["name"], "remember");
    assert!(call.data["entry"]["caller"].is_object());
}

#[test]
fn include_content_records_content_and_verifies() {
    let records = build(true);
    let text: String = records
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect();
    assert!(text.contains("SECRET-NOTE-one"));
    verify::verify(&records, None).unwrap();
}

#[test]
fn changing_recorded_content_fails() {
    let mut records = build(true);
    let i = records
        .iter()
        .position(|r| r.kind.ends_with("tool_log.call"))
        .unwrap();
    records[i].data["entry"]["arguments"]["text"] = json!("changed");
    let err = verify::verify(&records, None).unwrap_err();
    assert_eq!(err.line, Some(i + 1));
}

#[test]
fn changing_who_called_fails_the_signature() {
    let mut records = build(false);
    let i = records
        .iter()
        .position(|r| r.kind.ends_with("tool_log.call"))
        .unwrap();
    records[i].data["entry"]["caller"]["index"] = json!(9);
    let err = verify::verify(&records, None).unwrap_err();
    assert!(err.reason.contains("signature"), "{err}");
}

#[test]
fn changing_when_fails_the_signature() {
    let mut records = build(false);
    let i = records
        .iter()
        .position(|r| r.kind.ends_with("tool_log.call"))
        .unwrap();
    records[i].data["entry"]["created"] = json!("2026-12-15T09:00:00Z");
    assert!(verify::verify(&records, None).is_err());
}

#[test]
fn smuggling_content_into_a_digest_only_record_fails() {
    let mut records = build(false);
    let i = records
        .iter()
        .position(|r| r.kind.ends_with("tool_log.call"))
        .unwrap();
    records[i].data["entry"]["arguments"] = json!({"text": "added later"});
    diverge_ledger::chain::sign(&mut records[i], &key()).unwrap();
    rechain(&mut records, i + 1);
    let err = verify::verify(&records, None).unwrap_err();
    assert!(
        err.reason.contains("content member arguments present"),
        "{err}"
    );
}

#[test]
fn removing_a_log_record_breaks_the_chain() {
    let mut records = build(false);
    let i = records
        .iter()
        .position(|r| r.kind.ends_with("tool_log.call_result"))
        .unwrap();
    records.remove(i);
    assert!(verify::verify(&records, None).is_err());
}

#[test]
fn a_rebuilt_chain_missing_an_answer_reports_the_call_unanswered() {
    let mut records = build(false);
    let i = records
        .iter()
        .position(|r| r.kind.ends_with("tool_log.call_result"))
        .unwrap();
    records.remove(i);
    renumber(&mut records);
    let report = verify::verify(&records, None).unwrap();
    assert_eq!(report.tool_calls[0].answer, None);
}

#[test]
fn a_changed_entry_read_again_is_refused_on_export() {
    let records = build(false);
    let mut recorder = Recorder::resume("demo", key(), &records).unwrap();
    let mut frames = fixture("tool-log-2.jsonl");
    if let LogFrame::Item { entry, .. } = &mut frames[0] {
        entry.insert("name".into(), json!("other"));
    }
    let err = recorder
        .apply_logs(&tool(), &frames, false, "2026-12-15T12:00:00Z")
        .unwrap_err();
    assert!(err.contains("never changes"), "{err}");
}

#[test]
fn resuming_skips_entries_already_recorded() {
    let records = build(false);
    let mut recorder = Recorder::resume("demo", key(), &records).unwrap();
    let more = recorder
        .apply_logs(
            &tool(),
            &fixture("tool-log-2.jsonl"),
            false,
            "2026-12-15T12:00:00Z",
        )
        .unwrap();
    assert!(more.is_empty());
}

#[test]
fn agent_log_entries_are_refused() {
    let (mut recorder, _) = Recorder::create("demo", key(), "2026-12-15T11:00:00Z", None).unwrap();
    let frames = logs::parse_all("{\"item\":{\"agent\":{\"logs_index\":1,\"created\":\"2026-12-15T10:00:00Z\",\"type\":\"active\"}}}").unwrap();
    assert!(recorder.apply_logs(&tool(), &frames, false, "t").is_err());
}

#[test]
fn forbidden_is_an_error() {
    let (mut recorder, _) = Recorder::create("demo", key(), "2026-12-15T11:00:00Z", None).unwrap();
    assert!(
        recorder
            .apply_logs(&tool(), &[LogFrame::Forbidden], false, "t")
            .unwrap_err()
            .contains("logs")
    );
}

fn rechain(records: &mut [Record], from: usize) {
    for i in from..records.len() {
        records[i].ledgerprev = diverge_ledger::chain::record_hash(&records[i - 1]).unwrap();
        diverge_ledger::chain::sign(&mut records[i], &key()).unwrap();
    }
}

/// Renumber and re-chain after a removal, re-signing with the ledger key.
fn renumber(records: &mut [Record]) {
    for (i, record) in records.iter_mut().enumerate() {
        record.ledgerseq = i as u64;
        record.id = format!("demo-{i}");
    }
    records[0].ledgerprev = diverge_ledger::chain::GENESIS_PREV.into();
    diverge_ledger::chain::sign(&mut records[0], &key()).unwrap();
    rechain(records, 1);
}

#[test]
fn the_cli_exports_tool_logs_into_an_events_ledger() {
    let dir = std::env::temp_dir().join(format!("diverge-ledger-logs-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("ledger.key");
    let ledger = dir.join("demo.jsonl");
    let bin = env!("CARGO_BIN_EXE_diverge-ledger");
    let run = |args: &[&str]| Command::new(bin).args(args).output().unwrap();
    let k = key_path.to_str().unwrap();
    let l = ledger.to_str().unwrap();
    let body = r#"{"of":{"type":"tool","template":"bb22","owner":"template"}}"#;

    assert!(run(&["keygen", "--out", k]).status.success());
    assert!(
        run(&[
            "export",
            "--ledger",
            l,
            "--key",
            k,
            "--name",
            "cli",
            "--from-frames",
            "tests/fixtures/listing-1.jsonl"
        ])
        .status
        .success()
    );
    let out = run(&[
        "export-logs",
        "--ledger",
        l,
        "--key",
        k,
        "--body",
        body,
        "--from-frames",
        "tests/fixtures/tool-log-1.jsonl",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&[
        "export-logs",
        "--ledger",
        l,
        "--key",
        k,
        "--body",
        body,
        "--from-frames",
        "tests/fixtures/tool-log-2.jsonl",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&ledger).unwrap();
    assert!(!text.contains("SECRET"));

    let out = run(&["verify", l, "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["tool_calls"].as_array().unwrap().len(), 3);
    let out = run(&["verify", l]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("tool log: 3 calls and reads"));

    let out = run(&[
        "export-logs",
        "--ledger",
        l,
        "--key",
        k,
        "--body",
        r#"{"of":{"type":"agent","name":"writer"}}"#,
        "--from-frames",
        "tests/fixtures/tool-log-1.jsonl",
    ]);
    assert!(!out.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}
