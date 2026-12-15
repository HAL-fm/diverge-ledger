//! Reading `events list` from a daemon.
//!
//! The connection is Diverge's own: `diverge-sdk` dials the daemon's
//! WebSocket (port 14980 by default), performs the handshake with an
//! identity signed in on this host, and opens the `events list` scope.
//! Identities are read from where every Diverge program on the host
//! keeps them, `<root>/identities/` (default root `~/.diverge`). This
//! crate never copies, prints or stores a token or a key of an identity.

use diverge_sdk::daemon::endpoints::events::list;
use diverge_sdk::identities::{Identities, Name, Presenter};
use diverge_sdk::wire::client::dial::dial;
use futures_util::StreamExt as _;
use tokio::sync::mpsc;

use crate::frames::{self, Frame};

/// Which daemon, and as whom.
#[derive(Debug, Clone)]
pub struct Target {
    /// `host:14980`, or a `ws://` / `wss://` URL.
    pub address: String,
    /// The Diverge root holding the identities.
    pub root: std::path::PathBuf,
    pub issuer: String,
    pub subject: String,
}

/// What the reader sends on.
#[derive(Debug)]
pub enum Item {
    Frame(Frame),
    /// The connection ended, with why.
    Ended(String),
}

/// Dial, list events and, when `watch`, keep the list open. Frames are
/// sent on `tx` as they arrive. Returns when the stream ends, the
/// receiver is dropped, or `stop` resolves.
pub async fn subscribe(target: Target, body: Option<String>, watch: bool, tx: mpsc::Sender<Item>) -> Result<(), String> {
    let request: list::client::request::Frame = match body.as_deref().map(str::trim).filter(|b| !b.is_empty()) {
        Some(body) => serde_json::from_str(body).map_err(|e| format!("the events list body is not valid: {e}"))?,
        None => Default::default(),
    };
    let identities = Identities::open(&target.root).await.map_err(|e| format!("identities: {e}"))?;
    let presenter = Presenter::new(identities, Name { issuer: target.issuer.clone(), subject: target.subject.clone() }).expecting(None);
    let (handle, run, _peer) = dial(&target.address, &presenter, diverge_sdk::daemon::endpoints::cancels)
        .await
        .map_err(|e| format!("dialling {}: {e:?}", target.address))?;
    tokio::spawn(run);

    let (mut stream, cancel) = list::client::execute::execute(&handle, &request)
        .await
        .map_err(|e| format!("opening events list: {e:?}"))?;

    let outcome = loop {
        let next = tokio::select! {
            next = stream.next() => next,
            _ = tx.closed() => break Ok(()),
        };
        let Some(frame) = next else { break Ok(()) };
        let frame = match frame {
            Ok(frame) => frame,
            Err(e) => break Err(format!("reading events list: {e:?}")),
        };
        // The SDK's JSON form of the frame is what the CLI prints.
        let value = serde_json::to_value(&frame).map_err(|e| e.to_string())?;
        let parsed = match frames::parse_value(value) {
            Ok(parsed) => parsed,
            Err(e) => break Err(e.to_string()),
        };
        let listed = parsed == Frame::Listed;
        if tx.send(Item::Frame(parsed)).await.is_err() {
            break Ok(());
        }
        if listed && !watch {
            break Ok(());
        }
    };
    let _ = cancel.cancel().await;
    outcome
}
