//! A client action — what a person or an agent did — signed into the same
//! chain as the daemon's edges.

use diverge_ledger::chain::{self, Record};
use diverge_ledger::recorder::Recorder;
use diverge_ledger::verify;
use ed25519_dalek::SigningKey;
use serde_json::json;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn opening() -> (Recorder, Record) {
    Recorder::create("actions", key(), "2026-12-22T05:00:00Z", Some("demo")).unwrap()
}

fn action(resource: &str, verb: &str) -> serde_json::Value {
    json!({
        "resource": resource,
        "action": verb,
        "participant": "human",
        "participantId": "local-user",
        "consentBasis": "explicit_user_action",
    })
}

#[test]
fn an_action_is_sealed_into_the_chain_and_verify_reports_it() {
    let (mut recorder, first) = opening();
    let record = recorder
        .append_action("2026-12-22T05:01:00Z", "mesh://ledger", action("mesh://ledger", "open"))
        .unwrap();

    let trusted = record.ledgersig.as_ref().unwrap().key.clone();
    let report = verify::verify(&[first, record], Some(&trusted)).unwrap();

    assert_eq!(report.records, 2);
    assert_eq!(report.actions.len(), 1);
    let line = &report.actions[0];
    assert_eq!(line.resource, "mesh://ledger");
    assert_eq!(line.action, "open");
    assert_eq!(line.participant, "human");
    assert_eq!(line.participant_id, "local-user");
    assert_eq!(line.consent, "explicit_user_action");
    assert_eq!(line.record, "actions-1");
    // An action is not an edge: it has no standing and moves no edge.
    assert!(report.edges.is_empty());
}

#[test]
fn actions_continue_a_ledger_the_daemon_filled() {
    let (mut recorder, first) = opening();
    let one = recorder
        .append_action("2026-12-22T05:01:00Z", "mesh://factory", action("mesh://factory", "open"))
        .unwrap();
    let two = recorder
        .append_action("2026-12-22T05:02:00Z", "mesh://factory", action("mesh://factory", "refresh"))
        .unwrap();

    let trusted = one.ledgersig.as_ref().unwrap().key.clone();
    let report = verify::verify(&[first, one, two], Some(&trusted)).unwrap();
    assert_eq!(report.actions.len(), 2);
    assert_eq!(report.actions[1].action, "refresh");
}

#[test]
fn an_action_without_its_participant_is_refused() {
    let (_, first) = opening();
    let mut bad = chain::action(
        "actions",
        1,
        &chain::record_hash(&first).unwrap(),
        "2026-12-22T05:01:00Z",
        "mesh://ledger",
        json!({
            "resource": "mesh://ledger",
            "action": "open",
            "participant": "human",
            "consentBasis": "explicit_user_action",
        }),
    );
    chain::sign(&mut bad, &key()).unwrap();

    let error = verify::verify(&[first, bad], None).unwrap_err();
    assert!(
        error.reason.contains("participantId"),
        "expected the missing member to be named, got: {}",
        error.reason
    );
}

#[test]
fn an_altered_action_breaks_the_chain() {
    let (mut recorder, first) = opening();
    let record = recorder
        .append_action("2026-12-22T05:01:00Z", "mesh://ledger", action("mesh://ledger", "open"))
        .unwrap();

    let mut altered = record.clone();
    altered.data["action"] = json!("delete");

    let error = verify::verify(&[first, altered], None).unwrap_err();
    assert!(
        error.reason.contains("signature does not verify"),
        "expected a signature failure, got: {}",
        error.reason
    );
}
