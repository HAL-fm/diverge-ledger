//! The image's `.diverge/DIVERGE.md` and Containerfile: the document is the
//! one Diverge reads, states the schema the program generates, and every
//! base image is pinned.

use diverge_ledger::server::arguments::{self, Arguments};
use diverge_sdk::shared::containers::info::Document;
use serde_json::{Value, json};

const DOCUMENT: &str = include_str!("../.diverge/DIVERGE.md");
const CONTAINERFILE: &str = include_str!("../Containerfile");

fn frontmatter() -> Value {
    let mut lines = DOCUMENT.lines();
    assert_eq!(lines.next(), Some("---"), "the first line is exactly ---");
    let front: Vec<&str> = lines.by_ref().take_while(|l| *l != "---").collect();
    serde_json::from_str(&front.join("\n")).expect("the frontmatter is one JSON object")
}

#[test]
fn diverge_md_is_a_tool_document_diverge_accepts() {
    match Document::parse(DOCUMENT, false) {
        Ok(Document::Tool(_)) => {}
        Ok(other) => panic!("not a tool's document: {other:?}"),
        Err(e) => panic!("Diverge would refuse the document: {e:?}"),
    }
    assert!(DOCUMENT.len() <= diverge_sdk::shared::containers::info::MAX_BYTES as usize);
}

#[test]
fn diverge_md_matches_the_programs_schema() {
    let front = frontmatter();
    assert_eq!(
        front["schema"],
        arguments::schema(),
        "run `cargo build && python3 scripts/gen_diverge_md.py` after changing the arguments"
    );
    let mut members: Vec<&str> = front
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "description",
            "disk",
            "memory",
            "mode",
            "name",
            "schema",
            "scope",
            "type"
        ]
    );
    assert_eq!(front["type"], "tool");
    assert_eq!(front["scope"], "template");
    assert_eq!(front["mode"], "lazy");
    assert_eq!(front["name"], env!("CARGO_PKG_NAME"));
    assert_eq!(
        front["name"],
        diverge_ledger::server::NAME,
        "the image's name is the MCP server's name"
    );
    assert_eq!(front["schema"]["additionalProperties"], false);
    assert!(
        front["schema"].get("required").is_none(),
        "every argument has a default: {{}} is a whole template"
    );
    // The body is the hand-written one the generator appends.
    assert!(DOCUMENT.ends_with(include_str!("../.diverge-body.md")));
}

#[test]
fn every_base_image_is_pinned_and_the_build_is_locked() {
    let froms: Vec<&str> = CONTAINERFILE
        .lines()
        .filter(|l| l.starts_with("FROM "))
        .collect();
    assert_eq!(froms.len(), 2);
    for from in froms {
        assert!(from.contains("@sha256:"), "not pinned by digest: {from}");
    }
    assert!(CONTAINERFILE.contains("--locked"));
    assert!(CONTAINERFILE.contains("COPY .diverge /.diverge"));
    assert!(CONTAINERFILE.contains(r#"ENTRYPOINT ["/usr/local/bin/diverge-ledger", "serve"]"#));
    assert!(
        !CONTAINERFILE.contains("EXPOSE"),
        "only the proxy dials the program, on the loopback"
    );
}

#[test]
fn arguments_default_and_refuse_by_member() {
    let a = Arguments::parse(json!({})).unwrap();
    assert_eq!(a.ledger_name, "diverge");
    assert_eq!(a.directory, arguments::DEFAULT_DIRECTORY);
    assert!(!a.include_content);
    for (bad, member) in [
        (json!({"ledger_name": "has space"}), "ledger_name"),
        (json!({"ledger_name": ""}), "ledger_name"),
        (json!({"directory": "relative/path"}), "directory"),
        (json!({"directory": "/var/../etc"}), "directory"),
        (json!({"tool_logs": []}), "tool_logs"),
        (json!({"tool_logs": "some"}), "tool_logs"),
        (json!({"surprise": true}), "surprise"),
    ] {
        let why = Arguments::parse(bad.clone()).unwrap_err();
        assert!(why.contains(member), "{bad}: {why}");
    }
}

#[test]
fn permissions_are_least_privilege_and_decode_as_grants() {
    let template = "a".repeat(64);
    for (tool_logs, expected) in [
        (json!("none"), json!([{"events": ["list"]}])),
        (
            json!("any"),
            json!([{"events": ["list"]}, {"tools": {"actions": ["logs"], "within": "any"}}]),
        ),
        (
            json!([{"template": template, "owner": "template"}, {"template": template, "owner": {"agent": {"template": "b", "index": 2}}}]),
            json!([{"events": ["list"]}, {"tools": {"actions": ["logs"], "within": {"tools": [
                {"template": template, "owner": "template"},
                {"template": template, "owner": {"agent": {"template": "b", "index": 2}}}
            ]}}}]),
        ),
    ] {
        let a = Arguments::parse(json!({"tool_logs": tool_logs})).unwrap();
        assert_eq!(Value::Array(a.permissions()), expected);
        // Each decodes as the SDK's grant, and says the same when encoded again.
        let grants = diverge_ledger::server::register::grants(&a).unwrap();
        assert_eq!(serde_json::to_value(&grants).unwrap(), expected);
        // Nothing over agents, ever: agent logs carry conversation content.
        assert!(!expected.to_string().contains("\"agents"));
    }
}
