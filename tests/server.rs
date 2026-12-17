//! The tool server over HTTP, as the container proxy calls it: `/register`,
//! then MCP at `/mcp` (initialize, tools/list, tools/call).

use std::path::PathBuf;
use std::sync::Arc;

use diverge_ledger::frames;
use diverge_ledger::keys;
use diverge_ledger::recorder::Recorder;
use diverge_ledger::server::{State, router};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

/// A Streamable-HTTP MCP client, enough for the tests.
struct Mcp {
    http: reqwest::Client,
    url: String,
    session: Option<String>,
    next: u64,
}

impl Mcp {
    async fn post(&mut self, body: Value) -> Value {
        let mut request = self
            .http
            .post(&self.url)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json");
        if let Some(session) = &self.session {
            request = request.header("Mcp-Session-Id", session.clone());
        }
        let response = request.body(body.to_string()).send().await.unwrap();
        if let Some(id) = response.headers().get("mcp-session-id") {
            self.session = Some(id.to_str().unwrap().to_owned());
        }
        let text = response.text().await.unwrap();
        if text.trim().is_empty() {
            return Value::Null;
        }
        let json_text = text
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .find(|d| d.starts_with('{'))
            .map(str::to_owned)
            .unwrap_or(text);
        serde_json::from_str(&json_text).unwrap_or_else(|e| panic!("not JSON ({e}): {json_text}"))
    }

    /// Open a session; the answer to `initialize` too.
    async fn start(port: u16) -> (Mcp, Value) {
        let mut mcp = Mcp {
            http: reqwest::Client::new(),
            url: format!("http://127.0.0.1:{port}/mcp"),
            session: None,
            next: 1,
        };
        let init = mcp
            .post(json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}))
            .await;
        mcp.post(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        (mcp, init)
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        self.post(json!({"jsonrpc":"2.0","id":self.next,"method":method,"params":params}))
            .await
    }

    /// A tool call: whether it is an error result, and its value (the
    /// structured content, or the error's text).
    async fn call(&mut self, name: &str, arguments: Value) -> (bool, Value) {
        let answer = self
            .request("tools/call", json!({"name": name, "arguments": arguments}))
            .await;
        let result = &answer["result"];
        assert!(result.is_object(), "{answer}");
        if result["isError"].as_bool().unwrap_or(false) {
            (true, result["content"][0]["text"].clone())
        } else {
            (false, result["structuredContent"].clone())
        }
    }
}

async fn start() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = router(Arc::new(State::default()));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

fn scratch(name: &str) -> PathBuf {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).unwrap();
    let dir =
        std::env::temp_dir().join(format!("diverge-ledger-test-{name}-{}", hex::encode(bytes)));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

async fn register(port: u16, arguments: Value) -> (u16, Value) {
    let body = json!({
        "arguments": arguments,
        "template": "0".repeat(64),
        "owner": "template",
        "image": {"digest": format!("sha256:{}", "0".repeat(64))},
        "kind": "tool",
    });
    let response = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/register"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

/// A ledger from the fixture frames, signed with `key`, as JSONL.
fn fixture_ledger(key: SigningKey, name: &str) -> String {
    let (mut recorder, genesis) =
        Recorder::create(name, key, "2026-12-15T11:00:00Z", Some("demo-daemon")).unwrap();
    let mut records = vec![genesis];
    for (file, fresh) in [
        ("listing-1.jsonl", true),
        ("watch-2.jsonl", false),
        ("listing-3.jsonl", true),
    ] {
        if fresh {
            recorder.begin_listing();
        }
        let text = std::fs::read_to_string(format!("tests/fixtures/{file}")).unwrap();
        for frame in frames::parse_all(&text).unwrap() {
            records.extend(recorder.apply(&frame, "2026-12-15T11:00:01Z").unwrap());
        }
    }
    records.push(recorder.close("2026-12-15T11:00:02Z", "listed").unwrap());
    records
        .iter()
        .map(|r| serde_json::to_string(r).unwrap() + "\n")
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn register_once_with_least_privilege() {
    let port = start().await;
    let dir = scratch("register");
    // Wrong arguments are refused, naming the member, and register nothing.
    let (status, body) = register(port, json!({"ledger_name": "no spaces allowed"})).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["kind"], "arguments");
    assert!(
        body["error"].as_str().unwrap().contains("ledger_name"),
        "{body}"
    );
    // Right ones: 200, the grants, and a key made owner-only in the folder.
    let (status, body) = register(port, json!({"directory": dir.to_str().unwrap()})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!({"permissions": [{"events": ["list"]}]}));
    let key_file = dir.join("ledger.key");
    assert!(key_file.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // A second registration is refused, whatever it carries.
    let (status, body) = register(port, json!({"directory": dir.to_str().unwrap()})).await;
    assert_eq!(status, 409);
    assert_eq!(body["kind"], "registered");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn tool_logs_any_declares_the_logs_grant() {
    let port = start().await;
    let dir = scratch("logs-any");
    let (status, body) = register(
        port,
        json!({"directory": dir.to_str().unwrap(), "tool_logs": "any"}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["permissions"],
        json!([{"events": ["list"]}, {"tools": {"actions": ["logs"], "within": "any"}}])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn initialize_names_the_server_and_lists_the_tools() {
    let port = start().await;
    // The MCP server is up before any registration, as the contract requires.
    let (mut mcp, init) = Mcp::start(port).await;
    assert_eq!(
        init["result"]["serverInfo"]["name"], "diverge-ledger",
        "{init}"
    );
    let listed = mcp.request("tools/list", json!({})).await;
    let mut names: Vec<String> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["export", "export_logs", "read_ledger", "verify"]);
    for tool in listed["result"]["tools"].as_array().unwrap() {
        assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
    }
    // Before registration, only a ledger passed in can be verified.
    let (is_error, why) = mcp.call("read_ledger", json!({})).await;
    assert!(
        is_error && why.as_str().unwrap().contains("not registered"),
        "{why}"
    );
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let (is_error, report) = mcp
        .call("verify", json!({"ledger": fixture_ledger(key, "early")}))
        .await;
    assert!(!is_error, "{report}");
    assert_eq!(report["verified"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_round_trip_and_tamper_detection() {
    let port = start().await;
    let dir = scratch("verify");
    let (status, body) = register(
        port,
        json!({"directory": dir.to_str().unwrap(), "ledger_name": "demo"}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (mut mcp, _) = Mcp::start(port).await;

    // A ledger passed in, under its signer's key.
    let outside = SigningKey::from_bytes(&[7u8; 32]);
    let outside_public = keys::public_b64(&outside.verifying_key());
    let text = fixture_ledger(outside.clone(), "demo");
    let (is_error, report) = mcp
        .call(
            "verify",
            json!({"ledger": text, "public_key": outside_public}),
        )
        .await;
    assert!(!is_error, "{report}");
    assert_eq!(report["verified"], true, "{report}");
    assert_eq!(report["ledger"], "demo");
    assert_eq!(report["trusted_key_checked"], true);
    assert_eq!(
        report["records"].as_u64().unwrap() as usize,
        text.lines().count()
    );
    let standings: Vec<&str> = report["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["standing"].as_str().unwrap())
        .collect();
    assert!(
        standings.contains(&"absent"),
        "the absent standing is kept: {standings:?}"
    );

    // Tampered: one record's content changed.
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut record: Value = serde_json::from_str(&lines[2]).unwrap();
    let count = record["data"]["count"].as_u64().unwrap_or(0);
    record["data"]["count"] = json!(count + 1000);
    lines[2] = record.to_string();
    let tampered = lines.join("\n") + "\n";
    let (is_error, report) = mcp
        .call(
            "verify",
            json!({"ledger": tampered, "public_key": outside_public}),
        )
        .await;
    assert!(
        !is_error,
        "a ledger that fails is an answer, not a failure: {report}"
    );
    assert_eq!(report["verified"], false, "{report}");
    assert!(report["error"].is_string());

    // Dropped: one record removed from the middle.
    let mut lines: Vec<&str> = text.lines().collect();
    lines.remove(3);
    let (_, report) = mcp
        .call(
            "verify",
            json!({"ledger": lines.join("\n"), "public_key": outside_public}),
        )
        .await;
    assert_eq!(report["verified"], false, "{report}");

    // Re-signed by someone else: verifies only under the wrong key.
    let other = fixture_ledger(SigningKey::from_bytes(&[8u8; 32]), "demo");
    let (_, report) = mcp
        .call(
            "verify",
            json!({"ledger": other, "public_key": outside_public}),
        )
        .await;
    assert_eq!(report["verified"], false, "{report}");

    // A key parameter is base64, never a path.
    let (is_error, why) = mcp
        .call(
            "verify",
            json!({"ledger": text, "public_key": dir.join("ledger.key").to_str().unwrap()}),
        )
        .await;
    assert!(
        is_error && why.as_str().unwrap().contains("public_key"),
        "{why}"
    );

    // The tool's own ledger: empty at first...
    let (is_error, why) = mcp.call("verify", json!({})).await;
    assert!(is_error && why.as_str().unwrap().contains("empty"), "{why}");
    // ...then one signed with the tool's own key, read out and verified elsewhere.
    let own = keys::load(&dir.join("ledger.key")).unwrap();
    std::fs::write(
        dir.join("ledger.jsonl"),
        fixture_ledger(own.clone(), "demo"),
    )
    .unwrap();
    let (is_error, report) = mcp.call("verify", json!({})).await;
    assert!(!is_error, "{report}");
    assert_eq!(report["verified"], true, "{report}");
    let (is_error, page) = mcp.call("read_ledger", json!({})).await;
    assert!(!is_error, "{page}");
    assert_eq!(page["public_key"], keys::public_b64(&own.verifying_key()));
    assert_eq!(page["records"], page["returned"]);
    let (_, report) = mcp
        .call(
            "verify",
            json!({"ledger": page["jsonl"], "public_key": page["public_key"]}),
        )
        .await;
    assert_eq!(report["verified"], true, "{report}");
    let (_, partial) = mcp
        .call("read_ledger", json!({"offset": 1, "limit": 2}))
        .await;
    assert_eq!(partial["returned"], 2);
    assert_eq!(partial["jsonl"].as_str().unwrap().lines().count(), 2);

    // The own ledger tampered on disk is caught.
    let on_disk = std::fs::read_to_string(dir.join("ledger.jsonl")).unwrap();
    std::fs::write(
        dir.join("ledger.jsonl"),
        on_disk.replacen("demo-daemon", "evil-daemon", 1),
    )
    .unwrap();
    let (_, report) = mcp.call("verify", json!({})).await;
    assert_eq!(report["verified"], false, "{report}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn exports_need_the_proxy_and_the_owners_leave() {
    let port = start().await;
    let dir = scratch("export");
    let allowed = json!({"template": "c".repeat(64), "owner": "template"});
    let (status, body) = register(
        port,
        json!({"directory": dir.to_str().unwrap(), "tool_logs": [allowed]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (mut mcp, _) = Mcp::start(port).await;
    // A tool the owner did not name is refused before anything is asked.
    let (is_error, why) = mcp
        .call(
            "export_logs",
            json!({"tool": {"template": "d".repeat(64), "owner": "template"}}),
        )
        .await;
    assert!(
        is_error && why.as_str().unwrap().contains("tool_logs"),
        "{why}"
    );
    // A bad events list body is refused.
    let (is_error, why) = mcp
        .call("export", json!({"body": {"no_such_member": 1}}))
        .await;
    assert!(is_error, "{why}");
    // Outside a container there is no proxy at 127.0.0.1:80 (skipped if
    // something does listen there): a clear failure, and nothing written.
    if std::net::TcpStream::connect("127.0.0.1:80").is_err() {
        let (is_error, why) = mcp.call("export", json!({})).await;
        assert!(
            is_error && why.as_str().unwrap().contains("container proxy"),
            "{why}"
        );
        let (is_error, why) = mcp.call("export_logs", json!({"tool": allowed})).await;
        assert!(
            is_error && why.as_str().unwrap().contains("container proxy"),
            "{why}"
        );
        assert!(!dir.join("ledger.jsonl").exists(), "no proxy, no records");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
