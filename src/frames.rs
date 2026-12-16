//! Diverge events, and the frames `events list` answers with.
//!
//! A Diverge *event* is one edge of the daemon's event graph: a sender, a
//! receiver, and how many times something has passed between them. The
//! types are `diverge-sdk`'s own, so what is recorded is exactly what the
//! daemon reports.
//!
//! `diverge run events list` prints one JSON value per line, the answer
//! frame in its JSON form: `{"added":event}`, `{"changed":event}`,
//! `{"removed":event}`, `"listed"`, `"forbidden"` or `{"error":…}`.

use diverge_sdk::daemon::endpoints::events::Event;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use diverge_sdk::daemon::endpoints::events::{Event as DivergeEvent, Party};

/// What the daemon said of one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// The edge, listed or added.
    Added,
    /// The edge again, its count raised.
    Changed,
    /// The edge gone: its sender or its receiver was deleted.
    Removed,
}

impl Change {
    pub fn as_str(self) -> &'static str {
        match self {
            Change::Added => "added",
            Change::Changed => "changed",
            Change::Removed => "removed",
        }
    }
}

/// One line of an `events list` answer.
#[derive(Debug, Clone, PartialEq)]
pub enum Frame {
    Event {
        change: Change,
        event: Event,
    },
    /// Every event in the window has been sent.
    Listed,
    Forbidden,
    Error(Value),
}

/// A line that is not an `events list` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameError(pub String);

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Read one printed line. Blank lines are `Ok(None)`.
pub fn parse_line(line: &str) -> Result<Option<Frame>, FrameError> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(None);
    }
    let value: Value =
        serde_json::from_str(line).map_err(|e| FrameError(format!("not JSON: {e}: {line}")))?;
    parse_value(value).map(Some)
}

pub fn parse_value(value: Value) -> Result<Frame, FrameError> {
    if let Some(word) = value.as_str() {
        return match word {
            "listed" => Ok(Frame::Listed),
            "forbidden" => Ok(Frame::Forbidden),
            other => Err(FrameError(format!("unknown frame {other:?}"))),
        };
    }
    let Some(object) = value.as_object() else {
        return Err(FrameError(format!("not an events list frame: {value}")));
    };
    if object.len() != 1 {
        return Err(FrameError(format!("not an events list frame: {value}")));
    }
    let (key, payload) = object.iter().next().expect("one member");
    let change = match key.as_str() {
        "added" => Change::Added,
        "changed" => Change::Changed,
        "removed" => Change::Removed,
        "error" => return Ok(Frame::Error(payload.clone())),
        other => return Err(FrameError(format!("unknown frame {other:?}"))),
    };
    let event: Event = serde_json::from_value(payload.clone())
        .map_err(|e| FrameError(format!("the {key} event did not parse: {e}")))?;
    Ok(Frame::Event { change, event })
}

/// Every frame in a text of printed lines.
pub fn parse_all(text: &str) -> Result<Vec<Frame>, FrameError> {
    let mut frames = Vec::new();
    for (n, line) in text.lines().enumerate() {
        match parse_line(line) {
            Ok(Some(frame)) => frames.push(frame),
            Ok(None) => {}
            Err(e) => return Err(FrameError(format!("line {}: {e}", n + 1))),
        }
    }
    Ok(frames)
}
