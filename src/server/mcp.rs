//! The MCP server at `/mcp`: the ledger's tools.

use std::sync::Arc;
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServerHandler};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use super::State;
use super::arguments::{Arguments, ToolRef};
use super::store;
use crate::daemon::{self, Item};
use crate::sink::now;

pub const VERIFY: &str = "verify";
pub const EXPORT: &str = "export";
pub const EXPORT_LOGS: &str = "export_logs";
pub const READ_LEDGER: &str = "read_ledger";

/// How long one export may take before it is given up, and recorded so.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(120);
/// The most records one `read_ledger` returns.
const MAX_PAGE: usize = 5000;

const INSTRUCTIONS: &str = "diverge-ledger keeps a signed, hash-chained CloudEvents ledger of this daemon's events. \
`export` records a fresh `events list` (edges no longer listed are recorded absent), `export_logs` records one tool's log (digests only unless the owner chose otherwise), \
`read_ledger` returns the records and the public key, and `verify` checks a ledger's chain, signatures and standings, this tool's own or one passed in. \
Agent logs are never recorded.";

/// `verify`'s parameters.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyParameters {
    /// A ledger as JSONL text, one record a line. Absent: this tool's own ledger.
    #[serde(default)]
    pub ledger: Option<String>,
    /// The trusted Ed25519 public key, base64 of 32 bytes. Absent with this
    /// tool's own ledger: the tool's own key. Absent with a ledger passed in:
    /// the chain and signatures are checked against the key the ledger
    /// states, which proves integrity but not who signed it.
    #[serde(default)]
    pub public_key: Option<String>,
}

/// `export`'s parameters.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportParameters {
    /// The `events list` request body, as `diverge run events list` takes
    /// it. Absent is `{}`: every event. Never kept open: each export is one
    /// complete listing.
    #[serde(default)]
    pub body: Option<Map<String, Value>>,
}

/// `export_logs`'s parameters.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportLogsParameters {
    /// The tool whose log to record. It must be one the `tool_logs`
    /// argument allows.
    pub tool: ToolRef,
}

/// `read_ledger`'s parameters.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadLedgerParameters {
    /// The first record to return, counting from 0 (the genesis). Absent is 0.
    #[serde(default)]
    pub offset: Option<u64>,
    /// How many records to return, at most 5000. Absent is 1000.
    #[serde(default)]
    pub limit: Option<u64>,
}

fn tool<P: JsonSchema>(name: &'static str, description: &'static str) -> Tool {
    let schema = serde_json::to_value(schemars::schema_for!(P))
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    Tool::new(name, description, Arc::new(schema))
}

/// The ledger's MCP tools.
pub fn all() -> Vec<Tool> {
    vec![
        tool::<VerifyParameters>(
            VERIFY,
            "Verify a ledger offline: its hash chain, every Ed25519 signature, and the standings of its edges. Without `ledger`, this tool's own ledger under its own key. Answers {\"verified\": false, \"error\"} when it does not verify.",
        ),
        tool::<ExportParameters>(
            EXPORT,
            "Record a complete `events list` from this daemon into the ledger: new and changed edges, edges no longer listed as absent, then a listed and a closed record. Answers how many records were appended and the new head.",
        ),
        tool::<ExportLogsParameters>(
            EXPORT_LOGS,
            "Record one tool's log into the ledger, each entry once. Content (arguments, results) is recorded only as its SHA-256 unless the tool's owner set include_content. Only tools the tool_logs argument names.",
        ),
        tool::<ReadLedgerParameters>(
            READ_LEDGER,
            "Return a page of the ledger's records as JSONL, with the ledger's public key and key id, so it can be verified anywhere.",
        ),
    ]
}

/// The server one MCP session is served by. Every session is a clone, so
/// the state is the container's.
#[derive(Clone)]
pub struct Server {
    state: Arc<State>,
}

impl Server {
    pub fn new(state: Arc<State>) -> Server {
        Server { state }
    }
}

fn parameters<P: serde::de::DeserializeOwned>(request: CallToolRequestParams) -> Result<P, String> {
    serde_json::from_value(Value::Object(request.arguments.unwrap_or_default()))
        .map_err(|e| format!("parameters: {e}"))
}

fn registered(state: &State) -> Result<Arguments, String> {
    state
        .registered()
        .cloned()
        .ok_or_else(|| "the tool is not registered yet".to_string())
}

/// A public key as a parameter: base64 text only, never a path.
fn public_key(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.len() != 44
        || !text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
    {
        return Err("public_key: base64 of 32 bytes (44 characters)".into());
    }
    crate::keys::parse_public(text)?;
    Ok(text.to_string())
}

/// The call, by the tool's name, to its answer.
pub async fn call(state: &State, request: CallToolRequestParams) -> Result<Value, String> {
    match request.name.as_ref() {
        VERIFY => {
            let p: VerifyParameters = parameters(request)?;
            let trusted = p.public_key.as_deref().map(public_key).transpose()?;
            match p.ledger {
                Some(text) => store::verify_text(&text, trusted.as_deref()),
                None => {
                    let arguments = registered(state)?;
                    let _writer = state.writer.lock().await;
                    match trusted {
                        Some(key) => store::verify_text(&store::text(&arguments)?, Some(&key)),
                        None => store::verify_own(&arguments),
                    }
                }
            }
        }
        EXPORT => {
            let p: ExportParameters = parameters(request)?;
            export(state, p.body.unwrap_or_default()).await
        }
        EXPORT_LOGS => {
            let p: ExportLogsParameters = parameters(request)?;
            export_logs(state, p.tool).await
        }
        READ_LEDGER => {
            let p: ReadLedgerParameters = parameters(request)?;
            let arguments = registered(state)?;
            let offset = p.offset.unwrap_or(0) as usize;
            let limit = (p.limit.unwrap_or(1000) as usize).min(MAX_PAGE);
            let _writer = state.writer.lock().await;
            store::read(&arguments, offset, limit)
        }
        other => Err(format!("diverge-ledger has no tool named {other}")),
    }
}

/// Receive what a reader sends until it ends, or the timeout.
async fn collect(mut rx: mpsc::Receiver<Item>) -> Result<Vec<Item>, String> {
    let mut items = Vec::new();
    let read = async {
        while let Some(item) = rx.recv().await {
            items.push(item);
        }
    };
    tokio::time::timeout(EXPORT_TIMEOUT, read)
        .await
        .map_err(|_| {
            format!(
                "the daemon did not finish within {} seconds",
                EXPORT_TIMEOUT.as_secs()
            )
        })?;
    Ok(items)
}

/// `export`: one complete `events list` through the proxy, into the ledger.
async fn export(state: &State, body: Map<String, Value>) -> Result<Value, String> {
    let arguments = registered(state)?;
    let request: diverge_sdk::daemon::endpoints::events::list::client::request::Frame =
        serde_json::from_value(Value::Object(body))
            .map_err(|e| format!("body: not an events list request: {e}"))?;
    let _writer = state.writer.lock().await;
    // Dial before anything is written: no proxy, no records.
    let handle =
        state.client.daemon().await.map_err(|e| {
            format!("the daemon could not be reached through the container proxy: {e}")
        })?;
    let mut sink = store::open(&arguments)?;
    sink.recorder.begin_listing();
    let (tx, rx) = mpsc::channel::<Item>(256);
    let reader =
        tokio::spawn(async move { daemon::list_events_on(&handle, &request, false, tx).await });
    let collected = collect(rx).await;
    let mut failure = match &collected {
        Err(e) => Some(e.clone()),
        Ok(_) => None,
    };
    if failure.is_some() {
        reader.abort();
    } else {
        match reader.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => failure = Some(e),
            Err(e) => failure = Some(e.to_string()),
        }
    }
    let mut listed = false;
    for item in collected.unwrap_or_default() {
        match item {
            Item::Frame(frame) => {
                listed |= frame == crate::frames::Frame::Listed;
                let records = sink.recorder.apply(&frame, &now())?;
                sink.append(records)?;
            }
            Item::Log(_) => return Err("a logs entry on an events export".into()),
            Item::Ended(_) => {}
        }
    }
    let closed = sink
        .recorder
        .close(&now(), if failure.is_some() { "error" } else { "listed" })?;
    sink.append(vec![closed])?;
    if let Some(e) = failure {
        return Err(format!(
            "{e} (recorded as a closed record with reason \"error\")"
        ));
    }
    Ok(json!({"appended": sink.written, "head": sink.recorder.head(), "listed": listed}))
}

/// `export_logs`: one tool's log through the proxy, into the ledger.
async fn export_logs(state: &State, tool: ToolRef) -> Result<Value, String> {
    let arguments = registered(state)?;
    if !arguments.may_read_logs_of(&tool) {
        return Err("the tool_logs argument does not name this tool, so its log is not read (and the program holds no grant over it)".into());
    }
    let mut of = serde_json::to_value(&tool).map_err(|e| e.to_string())?;
    of.as_object_mut()
        .expect("a tool is an object")
        .insert("type".into(), json!("tool"));
    let body = json!({ "of": of });
    let tool_value = crate::logs::tool_of(&body)?;
    let request: diverge_sdk::daemon::endpoints::logs::client::request::Frame =
        serde_json::from_value(body).map_err(|e| format!("the logs request does not form: {e}"))?;
    let _writer = state.writer.lock().await;
    let handle =
        state.client.daemon().await.map_err(|e| {
            format!("the daemon could not be reached through the container proxy: {e}")
        })?;
    let mut sink = store::open(&arguments)?;
    let (tx, rx) = mpsc::channel::<Item>(256);
    let reader = tokio::spawn(async move { daemon::logs_on(&handle, &request, tx).await });
    let collected = collect(rx).await;
    let failure = match collected {
        Err(e) => {
            reader.abort();
            Some(e)
        }
        Ok(items) => {
            for item in items {
                match item {
                    Item::Log(frame) => {
                        let records = sink.recorder.apply_logs(
                            &tool_value,
                            std::slice::from_ref(&frame),
                            arguments.include_content,
                            &now(),
                        )?;
                        sink.append(records)?;
                    }
                    Item::Frame(_) => return Err("an events frame on a logs export".into()),
                    Item::Ended(_) => {}
                }
            }
            reader
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r)
                .err()
        }
    };
    match failure {
        Some(e) => Err(format!(
            "{e} ({} records were appended before it)",
            sink.written
        )),
        None => Ok(json!({"appended": sink.written, "head": sink.recorder.head()})),
    }
}

impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(super::NAME, env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(all()))
    }

    /// One tool, by name, on a task of its own that is waited for, so a
    /// request dropped part way does not leave a write half made. The call's
    /// own failure is its error result, for the caller to read.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if !all().iter().any(|t| t.name == request.name) {
            return Err(ErrorData::invalid_params(
                format!("diverge-ledger has no tool named {}", request.name),
                None,
            ));
        }
        let state = Arc::clone(&self.state);
        let outcome = match tokio::spawn(async move { call(&state, request).await }).await {
            Ok(outcome) => outcome,
            Err(e) => Err(e.to_string()),
        };
        Ok(CallToolResponse::from(match outcome {
            Ok(value) => CallToolResult::structured(value),
            Err(e) => CallToolResult::error(vec![ContentBlock::text(e)]),
        }))
    }
}
