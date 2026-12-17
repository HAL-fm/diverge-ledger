//! The Diverge tool server: `diverge-ledger serve`, the program of the
//! `diverge-ledger` tool image.
//!
//! It answers the container contract: `POST /register` once, with the
//! grants it holds, and an MCP server over Streamable HTTP at `/mcp`
//! whose `initialize` names it `diverge-ledger`. It listens on the
//! container's loopback, on `$PORT` or 8080; its only caller is the
//! container proxy.
//!
//! # How it reaches the daemon's data
//!
//! A tool's program may open the daemon protocol through the proxy, at
//! `ws://127.0.0.1:80/daemon`, and is served there under exactly the grants
//! it declared at `/register` (Diverge 1.0.5 specification, Images,
//! Program/Permissions and Proxy/Daemon). The grant kinds include `events`
//! with the one action `list`, which permits `events list`, and `tools` with
//! `logs`. So the program declares `{"events":["list"]}`, and
//! `{"tools":{"actions":["logs"],"within":…}}` only over the tools its
//! `tool_logs` argument names. It declares nothing over agents: agent logs
//! carry conversation content and are never recorded. The reference
//! daemon judges a container by exactly those grants, and `list` over the
//! events reaches the whole graph (`diverge-daemon`'s `judge/events.rs`).
//!
//! The ledger is a file in the `directory` argument, signed with a key made
//! there on first use. `verify` needs no daemon at all.

pub mod arguments;
pub mod mcp;
pub mod register;
pub mod store;

use std::sync::{Arc, OnceLock};

use diverge_sdk::container_proxy::inside::Client;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};

use arguments::Arguments;

/// The name the MCP server gives itself: the prefix agents see its tools
/// under (`diverge-ledger_verify`, …).
pub const NAME: &str = "diverge-ledger";

/// What every MCP session and `/register` share: the registration, the
/// proxy beside the program, and the lock that keeps one writer on the
/// ledger at a time.
#[derive(Default)]
pub struct State {
    registered: OnceLock<Arguments>,
    pub client: Client,
    pub writer: tokio::sync::Mutex<()>,
}

impl State {
    /// The arguments, once registered.
    pub fn registered(&self) -> Option<&Arguments> {
        self.registered.get()
    }

    /// Register: `false` when the tool already was.
    pub fn register(&self, arguments: Arguments) -> bool {
        self.registered.set(arguments).is_ok()
    }
}

/// The router: `/register` and `/mcp`, sharing one state.
pub fn router(state: Arc<State>) -> axum::Router {
    // No session ends for being idle or slow to begin: the proxy keeps one
    // session for the container's life.
    let mut sessions = LocalSessionManager::default();
    sessions.session_config.keep_alive = None;
    sessions.session_config.init_timeout = None;
    let server = mcp::Server::new(Arc::clone(&state));
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(sessions),
        StreamableHttpServerConfig::default(),
    );
    axum::Router::new()
        .route("/register", axum::routing::post(register::register))
        .with_state(state)
        .nest_service("/mcp", service)
}

/// Serve on the loopback, at `$PORT` or 8080, until the process ends.
pub async fn serve() -> Result<(), String> {
    let port = diverge_sdk::container_proxy::inside::port();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| format!("binding 127.0.0.1:{port}: {e}"))?;
    eprintln!("diverge-ledger: serving on 127.0.0.1:{port}");
    axum::serve(listener, router(Arc::new(State::default())))
        .await
        .map_err(|e| e.to_string())
}
