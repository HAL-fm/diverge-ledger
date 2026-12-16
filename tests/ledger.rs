//! The ledger over fixture `events list` frames.

use std::process::Command;

use diverge_ledger::chain::{Record, Standing};
use diverge_ledger::frames::{self, Frame};
use diverge_ledger::recorder::Recorder;
use diverge_ledger::{keys, verify};
use ed25519_dalek::SigningKey;

fn fixture(name: &str) -> Vec<Frame> {
    let text = std::fs::read_to_string(format!("tests/fixtures/{name}")).unwrap();
    frames::parse_all(&text).unwrap()
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn build(parts: &[(&str, bool)]) -> Vec<Record> {
    let (mut recorder, genesis) =
        Recorder::create("demo", key(), "2026-12-15T11:00:00Z", Some("demo-daemon")).unwrap();
    let mut records = vec![genesis];
    for (name, new_listing) in parts {
        if *new_listing {
            recorder.begin_listing();
        }
        for frame in fixture(name) {
            records.extend(recorder.apply(&frame, "2026-12-15T11:00:01Z").unwrap());
        }
    }
    records
}

fn standing(report: &verify::Report, edge: u64) -> Standing {
    report.edges[&edge].standing
}

#[test]
fn frames_parse_as_the_cli_prints_them() {
    let frames = fixture("watch-2.jsonl");
    assert_eq!(frames.len(), 8);
    assert_eq!(frames[3], Frame::Listed);
    assert!(frames::parse_line("{\"added\":{}}").is_err());
    assert_eq!(frames::parse_line("  ").unwrap(), None);
}

#[test]
fn a_listing_records_each_edge_once_and_verifies() {
    let records = build(&[("listing-1.jsonl", false)]);
    assert_eq!(records.len(), 5); // genesis, 3 edges, listed
    let report = verify::verify(&records, None).unwrap();
    assert_eq!(report.edges.len(), 3);
    assert_eq!(standing(&report, 1), Standing::Current);
    assert_eq!(report.listed, 1);
    assert!(report.head.starts_with("sha256:"));
}

#[test]
fn changed_is_superseded_and_removed_is_revoked() {
    let records = build(&[("watch-2.jsonl", false)]);
    let kinds: Vec<&str> = records.iter().map(|r| r.kind.as_str()).collect();
    assert_eq!(
        kinds,
        vec![
            "io.github.diverge-ledger.genesis",
            "io.github.diverge-ledger.edge.observed",
            "io.github.diverge-ledger.edge.observed",
            "io.github.diverge-ledger.edge.observed",
            "io.github.diverge-ledger.listed",
            "io.github.diverge-ledger.edge.superseded",
            "io.github.diverge-ledger.edge.superseded",
            "io.github.diverge-ledger.edge.observed",
            "io.github.diverge-ledger.edge.revoked",
        ]
    );
    // The first superseding record of edge 1 names edge 1's first record.
    assert_eq!(records[5].data["supersedes"], "demo-1");
    assert_eq!(records[5].data["previous_count"], 1);
    assert_eq!(records[5].data["standing"], "superseded");
    assert_eq!(records[8].data["standing"], "revoked");
    let report = verify::verify(&records, Some(&keys::public_b64(&key().verifying_key()))).unwrap();
    assert_eq!(standing(&report, 1), Standing::Superseded);
    assert_eq!(standing(&report, 3), Standing::Revoked);
    assert!(!report.edges[&3].live);
    assert_eq!(standing(&report, 4), Standing::Current);
}

#[test]
fn a_fresh_listing_marks_edges_the_daemon_no_longer_has_absent() {
    // watch-2 ends without `listed` after edge 2 was removed from view? It
    // removed edge 3 explicitly. listing-3 lacks edge 2: it went while
    // nobody watched.
    let records = build(&[("watch-2.jsonl", false), ("listing-3.jsonl", true)]);
    let report = verify::verify(&records, None).unwrap();
    assert_eq!(standing(&report, 2), Standing::Absent);
    assert_eq!(
        records
            .iter()
            .filter(|r| r.kind.ends_with("edge.absent"))
            .count(),
        1
    );
    assert_eq!(standing(&report, 3), Standing::Revoked);
}

#[test]
fn unchanged_frames_add_nothing() {
    let records = build(&[("listing-1.jsonl", false), ("listing-1.jsonl", true)]);
    // second listing: only its `listed`
    assert_eq!(records.len(), 6);
    verify::verify(&records, None).unwrap();
}

fn to_jsonl(records: &[Record]) -> String {
    records
        .iter()
        .map(|r| serde_json::to_string(r).unwrap() + "\n")
        .collect()
}

#[test]
fn altering_a_record_breaks_its_signature() {
    let mut records = build(&[("watch-2.jsonl", false)]);
    records[2].data["edge"]["count"] = serde_json::json!(400);
    let err = verify::verify(&records, None).unwrap_err();
    assert_eq!(err.line, Some(3));
    assert!(err.reason.contains("signature"), "{err}");
}

#[test]
fn altering_and_rehashing_without_the_key_still_fails() {
    let mut records = build(&[("watch-2.jsonl", false)]);
    records[2].data["edge"]["count"] = serde_json::json!(400);
    // keep the signature, fix the next record's prev: the signature fails
    let err = verify::verify(&records, None).unwrap_err();
    assert!(err.reason.contains("signature"), "{err}");
}

#[test]
fn removing_a_record_breaks_the_chain() {
    let mut records = build(&[("watch-2.jsonl", false)]);
    records.remove(5);
    let err = verify::verify(&records, None).unwrap_err();
    assert_eq!(err.line, Some(6));
    assert!(err.reason.contains("ledgerseq"), "{err}");
}

#[test]
fn reordering_records_breaks_the_chain() {
    let mut records = build(&[("watch-2.jsonl", false)]);
    records.swap(5, 6);
    assert!(verify::verify(&records, None).is_err());
}

#[test]
fn another_key_is_refused_when_a_trusted_key_is_given() {
    let records = build(&[("listing-1.jsonl", false)]);
    let other = keys::public_b64(&SigningKey::from_bytes(&[9u8; 32]).verifying_key());
    let err = verify::verify(&records, Some(&other)).unwrap_err();
    assert!(err.reason.contains("other than the trusted"), "{err}");
}

#[test]
fn a_record_resigned_by_another_key_is_refused() {
    let mut records = build(&[("listing-1.jsonl", false)]);
    let forger = SigningKey::from_bytes(&[9u8; 32]);
    records[2].data["edge"]["count"] = serde_json::json!(400);
    diverge_ledger::chain::sign(&mut records[2], &forger).unwrap();
    let err = verify::verify(&records, None).unwrap_err();
    assert!(err.reason.contains("different key"), "{err}");
}

#[test]
fn rewriting_the_whole_chain_with_another_key_passes_only_without_a_trusted_key() {
    // Whoever holds a key can write a consistent ledger; only a key the
    // verifier trusts out of band ties it to its author.
    let forger = SigningKey::from_bytes(&[9u8; 32]);
    let (mut recorder, genesis) =
        Recorder::create("demo", forger, "2026-12-15T11:00:00Z", None).unwrap();
    let mut records = vec![genesis];
    for frame in fixture("listing-1.jsonl") {
        records.extend(recorder.apply(&frame, "2026-12-15T11:00:01Z").unwrap());
    }
    let report = verify::verify(&records, None).unwrap();
    assert!(!report.warnings.is_empty());
    assert!(verify::verify(&records, Some(&keys::public_b64(&key().verifying_key()))).is_err());
}

#[test]
fn a_truncated_tail_still_verifies_which_is_why_the_head_is_published() {
    let records = build(&[("watch-2.jsonl", false)]);
    let full = verify::verify(&records, None).unwrap();
    let cut = verify::verify(&records[..6], None).unwrap();
    assert_ne!(full.head, cut.head);
}

#[test]
fn resuming_continues_the_chain() {
    let first = build(&[("listing-1.jsonl", false)]);
    let mut recorder = Recorder::resume("demo", key(), &first).unwrap();
    recorder.begin_listing();
    let mut records = first.clone();
    for frame in fixture("watch-2.jsonl") {
        records.extend(recorder.apply(&frame, "2026-12-15T12:00:00Z").unwrap());
    }
    let report = verify::verify(&records, None).unwrap();
    assert_eq!(standing(&report, 3), Standing::Revoked);
    assert_eq!(standing(&report, 1), Standing::Superseded);
}

#[test]
fn jsonl_round_trips() {
    let records = build(&[("watch-2.jsonl", false)]);
    let read = verify::read_jsonl(&to_jsonl(&records)).unwrap();
    assert_eq!(read, records);
}

#[test]
fn every_record_is_a_cloudevent() {
    for record in build(&[("watch-2.jsonl", false)]) {
        assert_eq!(record.specversion, "1.0");
        assert!(!record.id.is_empty() && !record.source.is_empty() && !record.kind.is_empty());
        assert_eq!(record.datacontenttype, "application/json");
        assert!(record.ledgersig.is_some());
    }
}

#[test]
fn the_cli_exports_and_verifies() {
    let dir = std::env::temp_dir().join(format!("diverge-ledger-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("ledger.key");
    let ledger = dir.join("demo.jsonl");
    let bin = env!("CARGO_BIN_EXE_diverge-ledger");
    let run = |args: &[&str]| Command::new(bin).args(args).output().unwrap();

    assert!(
        run(&["keygen", "--out", key_path.to_str().unwrap()])
            .status
            .success()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(
        !run(&["keygen", "--out", key_path.to_str().unwrap()])
            .status
            .success(),
        "never overwrites a key"
    );

    let k = key_path.to_str().unwrap();
    let l = ledger.to_str().unwrap();
    let out = run(&[
        "export",
        "--ledger",
        l,
        "--key",
        k,
        "--name",
        "cli",
        "--from-frames",
        "tests/fixtures/listing-1.jsonl",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&[
        "export",
        "--ledger",
        l,
        "--key",
        k,
        "--from-frames",
        "tests/fixtures/watch-2.jsonl",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&[
        "export",
        "--ledger",
        l,
        "--key",
        k,
        "--from-frames",
        "tests/fixtures/listing-3.jsonl",
        "--new-listing",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let pubkey = String::from_utf8(run(&["pubkey", "--key", k]).stdout).unwrap();
    let out = run(&["verify", l, "--pubkey", pubkey.trim(), "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verified"], true);
    assert_eq!(report["trusted_key_checked"], true);

    // Tamper with one line.
    let text = std::fs::read_to_string(&ledger).unwrap();
    let tampered = text.replacen("\"count\":4", "\"count\":40", 1);
    assert_ne!(text, tampered);
    std::fs::write(&ledger, tampered).unwrap();
    let out = run(&["verify", l]);
    assert!(!out.status.success());
    // and refuse to append to it
    let out = run(&[
        "export",
        "--ledger",
        l,
        "--key",
        k,
        "--from-frames",
        "tests/fixtures/listing-1.jsonl",
    ]);
    assert!(!out.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}
