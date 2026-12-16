//! diverge-ledger: a signed, hash-chained CloudEvents ledger of the events
//! a Diverge daemon reports.
//!
//! Two ways to run it: the CLI beside a daemon (`export`, `export-logs`,
//! `verify`), and the Diverge tool image, whose program is [`server`]
//! (`diverge-ledger serve`).

pub mod chain;
pub mod frames;
pub mod daemon;
pub mod keys;
pub mod logs;
pub mod recorder;
pub mod server;
pub mod sink;
pub mod verify;
