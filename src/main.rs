//! `diverge-ledger`: export Diverge daemon events as a signed,
//! hash-chained CloudEvents ledger, and verify one offline.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use diverge_ledger::chain::Record;
use diverge_ledger::daemon::{Item, Target};
use diverge_ledger::frames::{self, Frame};
use diverge_ledger::recorder::Recorder;
use diverge_ledger::{keys, verify};
use tokio::sync::mpsc;

#[derive(Parser)]
#[command(name = "diverge-ledger", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Make an Ed25519 ledger key, written owner-only to FILE.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print a key's public half (base64) and key id.
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    /// Record events into LEDGER: from a daemon, or from printed
    /// `events list` frames (`--from-frames`).
    Export {
        /// The ledger file (JSONL). Created if absent, continued if present.
        #[arg(long)]
        ledger: PathBuf,
        /// The ledger signing key.
        #[arg(long)]
        key: PathBuf,
        /// The ledger's name, used in record ids and source. Required
        /// for a new ledger; for an existing one it must match.
        #[arg(long)]
        name: Option<String>,
        /// A label for the daemon, written in the genesis only.
        #[arg(long)]
        daemon_label: Option<String>,
        /// Read printed `events list` frames from FILE, or `-` for stdin,
        /// instead of a daemon.
        #[arg(long)]
        from_frames: Option<String>,
        /// The daemon's address: `host:14980` or a ws:// / wss:// URL.
        #[arg(long)]
        address: Option<String>,
        /// The issuer of the identity to dial as.
        #[arg(long)]
        issuer: Option<String>,
        /// The subject of the identity to dial as.
        #[arg(long)]
        subject: Option<String>,
        /// The Diverge root holding identities. Default `~/.diverge`.
        #[arg(long)]
        root: Option<PathBuf>,
        /// The `events list` request body. Default `{}`: every event.
        #[arg(long)]
        body: Option<String>,
        /// Keep the list open and record changes as they come, until
        /// `--seconds` pass, Ctrl-C, or stdin closes with `--until-stdin-eof`.
        #[arg(long)]
        watch: bool,
        /// With `--watch`, stop after this many seconds.
        #[arg(long)]
        seconds: Option<u64>,
        /// With `--watch`, stop when stdin reaches end of file.
        #[arg(long)]
        until_stdin_eof: bool,
        /// With `--from-frames`, treat the frames as a fresh listing, so
        /// edges the ledger holds that are not listed are recorded absent.
        #[arg(long)]
        new_listing: bool,
    },

    /// Sign one action into LEDGER: something a client did (a person or an
    /// agent acting through a console), recorded in the same chain as the
    /// daemon's edges. The content comes from the caller, not from a daemon.
    Append {
        /// The ledger file (JSONL). Must exist: this continues a ledger.
        #[arg(long)]
        ledger: PathBuf,
        /// The ledger signing key.
        #[arg(long)]
        key: PathBuf,
        /// What was acted on: a URI, e.g. `mesh://factory` or `portal://cards/card-ledger`.
        #[arg(long)]
        resource: String,
        /// The verb, e.g. `open`, `deploy`, `approve`.
        #[arg(long)]
        action: String,
        /// `human`, `agent`, `process` or `wasm_module`.
        #[arg(long)]
        participant: String,
        /// Who: an account subject, `local-user`, an agent name.
        #[arg(long)]
        participant_id: String,
        /// `explicit_user_action`, `delegated_policy`, `system_bootstrap` or `revoked`.
        #[arg(long)]
        consent: String,
        /// The digest of the content the action touched, if it had one.
        #[arg(long)]
        content_digest: Option<String>,
        /// Extra facts, as a JSON object.
        #[arg(long)]
        metadata: Option<String>,
    },

    /// Record one tool's log into LEDGER: from a daemon, or from printed
    /// "logs" frames (--from-frames). Arguments, results and other
    /// content are left out and only their digests recorded, unless
    /// --include-content.
    ExportLogs {
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        key: PathBuf,
        /// Required for a new ledger.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        daemon_label: Option<String>,
        /// The "logs" request body, whose "of" names the tool:
        /// {"of":{"type":"tool","template":"<id>","owner":"template"}}.
        /// With --from-frames it only names the tool.
        #[arg(long)]
        body: String,
        /// Read printed "logs" frames from FILE, or - for stdin.
        #[arg(long)]
        from_frames: Option<String>,
        #[arg(long)]
        address: Option<String>,
        #[arg(long)]
        issuer: Option<String>,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        root: Option<PathBuf>,
        /// Record arguments, results, errors, URIs, notifications and
        /// command bodies, not only their digests. They may be sensitive.
        #[arg(long)]
        include_content: bool,
        /// With a daemon, keep reading new entries as they land, until
        /// --seconds pass, Ctrl-C, or stdin closes with --until-stdin-eof.
        /// Sets "watch": true in the request.
        #[arg(long)]
        watch: bool,
        #[arg(long)]
        seconds: Option<u64>,
        #[arg(long)]
        until_stdin_eof: bool,
    },
    /// Serve the Diverge tool: `POST /register` and MCP at `/mcp` on
    /// 127.0.0.1:$PORT (8080 when unset). The tool image's entrypoint.
    Serve,
    /// Print the JSON Schema of the tool's arguments: the `schema` of the
    /// image's `.diverge/DIVERGE.md`.
    Schema,
    /// Verify a ledger offline: chain, signatures and standings.
    Verify {
        ledger: PathBuf,
        /// The trusted public key, base64 or a file holding it.
        #[arg(long)]
        pubkey: Option<String>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn default_root() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".diverge")
}

/// A ledger open for appending.
struct Sink {
    path: PathBuf,
    recorder: Recorder,
    written: usize,
    /// Held for as long as the sink lives: one writer at a time, so two
    /// processes cannot both resume at the same sequence number and append a
    /// record the chain will not verify.
    _lock: std::fs::File,
}

impl Sink {
    fn append(&mut self, records: Vec<Record>) -> Result<(), String> {
        if records.is_empty() {
            return Ok(());
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        for record in &records {
            let line = serde_json::to_string(record).map_err(|e| e.to_string())?;
            writeln!(file, "{line}").map_err(|e| e.to_string())?;
        }
        file.sync_data().map_err(|e| e.to_string())?;
        self.written += records.len();
        Ok(())
    }
}

fn open_sink(
    ledger: &Path,
    key_path: &Path,
    name: Option<String>,
    daemon_label: Option<&str>,
) -> Result<Sink, String> {
    let key = keys::load(key_path)?;

    // One writer at a time. The lock is taken before the existing records are
    // read, because the sequence number and the previous hash both come from
    // them: two writers reading at once would each append the same sequence
    // and the chain would no longer verify. The lock file lives beside the
    // ledger and is released when the Sink is dropped.
    let lock_path = ledger.with_extension("lock");
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("{}: {e}", lock_path.display()))?;
    lock.lock()
        .map_err(|e| format!("could not lock {}: {e}", lock_path.display()))?;

    let existing = if ledger.exists() {
        fs::read_to_string(ledger).map_err(|e| e.to_string())?
    } else {
        String::new()
    };
    if existing.trim().is_empty() {
        let name = name.ok_or("--name is required to create a ledger")?;
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err("--name: use letters, digits, '-', '_' or '.'".into());
        }
        let (recorder, genesis) = Recorder::create(&name, key, &now(), daemon_label)?;
        let mut sink = Sink {
            path: ledger.into(),
            recorder,
            written: 0,
            _lock: lock,
        };
        sink.append(vec![genesis])?;
        Ok(sink)
    } else {
        let records = verify::read_jsonl(&existing)
            .map_err(|e| format!("the existing ledger does not read: {e}"))?;
        let report = verify::verify(&records, Some(&keys::public_b64(&key.verifying_key())))
            .map_err(|e| format!("the existing ledger does not verify, not appending: {e}"))?;
        if let Some(name) = name
            && name != report.ledger
        {
            return Err(format!(
                "--name {name} is not the ledger's name {}",
                report.ledger
            ));
        }
        let recorder = Recorder::resume(&report.ledger, key, &records)?;
        Ok(Sink {
            path: ledger.into(),
            recorder,
            written: 0,
            _lock: lock,
        })
    }
}

fn read_frames(from: &str) -> Result<Vec<Frame>, String> {
    let text = if from == "-" {
        std::io::read_to_string(std::io::stdin()).map_err(|e| e.to_string())?
    } else {
        fs::read_to_string(from).map_err(|e| format!("{from}: {e}"))?
    };
    frames::parse_all(&text).map_err(|e| e.to_string())
}

async fn export_daemon(
    sink: &mut Sink,
    target: Target,
    body: Option<String>,
    watch: bool,
    seconds: Option<u64>,
    until_eof: bool,
) -> Result<(), String> {
    let (tx, mut rx) = mpsc::channel::<Item>(256);
    let reader = tokio::spawn(diverge_ledger::daemon::subscribe(
        target,
        body,
        watch,
        tx.clone(),
    ));
    let stop_tx = tx.clone();
    drop(tx);
    if watch {
        tokio::spawn(async move {
            let deadline = async {
                match seconds {
                    Some(s) => tokio::time::sleep(std::time::Duration::from_secs(s)).await,
                    None => std::future::pending().await,
                }
            };
            let eof = async {
                if until_eof {
                    let _ = tokio::task::spawn_blocking(|| {
                        let stdin = std::io::stdin();
                        for line in stdin.lock().lines() {
                            if line.is_err() {
                                break;
                            }
                        }
                    })
                    .await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                _ = deadline => {},
                _ = eof => {},
                _ = tokio::signal::ctrl_c() => {},
            }
            let _ = stop_tx.send(Item::Ended("stopped".into())).await;
        });
    }
    let mut reason = "listed";
    let mut failure = None;
    while let Some(item) = rx.recv().await {
        match item {
            Item::Frame(frame) => {
                let records = sink.recorder.apply(&frame, &now())?;
                sink.append(records)?;
            }
            Item::Log(_) => return Err("a logs entry on an events export".into()),
            Item::Ended(why) => {
                reason = if why == "stopped" {
                    "stopped"
                } else {
                    "connection ended"
                };
                break;
            }
        }
    }
    if !watch {
        reason = "listed";
    }
    match reader.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => failure = Some(e),
        Err(e) => failure = Some(e.to_string()),
    }
    let closed = sink
        .recorder
        .close(&now(), if failure.is_some() { "error" } else { reason })?;
    sink.append(vec![closed])?;
    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn verify_cmd(ledger: &Path, pubkey: Option<String>, json: bool) -> Result<(), String> {
    let text = fs::read_to_string(ledger).map_err(|e| format!("{}: {e}", ledger.display()))?;
    let records = verify::read_jsonl(&text).map_err(|e| e.to_string())?;
    let report = verify::verify(&records, pubkey.as_deref()).map_err(|e| e.to_string())?;
    let count = |s: diverge_ledger::chain::Standing| {
        report.edges.values().filter(|e| e.standing == s).count()
    };
    use diverge_ledger::chain::Standing::*;
    if json {
        let edges: Vec<_> = report
            .edges
            .iter()
            .map(|(id, e)| serde_json::json!({"edge": id, "standing": e.standing, "live": e.live, "count": e.event.count, "record": e.record_id}))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "verified": true,
                "ledger": report.ledger,
                "records": report.records,
                "key_id": report.key_id,
                "public_key": report.public_key,
                "trusted_key_checked": pubkey.is_some(),
                "head": report.head,
                "listings": report.listed,
                "edges": edges,
                "tool_calls": report.tool_calls,
                "actions": report.actions,
                "warnings": report.warnings,
            }))
            .unwrap()
        );
    } else {
        println!(
            "verified: ledger {}, {} records",
            report.ledger, report.records
        );
        println!(
            "key:      {} ({}){}",
            report.key_id,
            report.public_key,
            if pubkey.is_some() {
                ", the trusted key"
            } else {
                ""
            }
        );
        println!("head:     {}", report.head);
        println!(
            "edges:    {} ({} current, {} superseded, {} revoked, {} absent)",
            report.edges.len(),
            count(Current),
            count(Superseded),
            count(Revoked),
            count(Absent)
        );
        for (id, e) in &report.edges {
            println!(
                "  edge {id}: {}, count {}",
                e.standing.as_str(),
                e.event.count
            );
        }
        if !report.tool_calls.is_empty() {
            println!("tool log: {} calls and reads", report.tool_calls.len());
        }
        for c in &report.tool_calls {
            println!(
                "  {} {} #{}: {} by {} at {}, answer: {}{}",
                c.tool,
                c.ask,
                c.logs_index,
                c.what,
                c.caller,
                c.called_at.as_str().unwrap_or("?"),
                c.answer.as_deref().unwrap_or("none recorded"),
                c.answered_at
                    .as_ref()
                    .and_then(|t| t.as_str())
                    .map(|t| format!(" at {t}"))
                    .unwrap_or_default(),
            );
        }
        for w in &report.warnings {
            println!("warning:  {w}");
        }
    }
    Ok(())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result: Result<(), String> = async {
        match cli.command {
            Command::Keygen { out } => {
                let key = keys::generate();
                keys::save(&key, &out)?;
                println!("wrote {} (keep it private)", out.display());
                println!("public key: {}", keys::public_b64(&key.verifying_key()));
                println!("key id:     {}", keys::key_id(&key.verifying_key()));
                Ok(())
            }
            Command::Pubkey { key } => {
                let key = keys::load(&key)?;
                println!("{}", keys::public_b64(&key.verifying_key()));
                eprintln!("key id: {}", keys::key_id(&key.verifying_key()));
                Ok(())
            }
            Command::Export {
                ledger,
                key,
                name,
                daemon_label,
                from_frames,
                address,
                issuer,
                subject,
                root,
                body,
                watch,
                seconds,
                until_stdin_eof,
                new_listing,
            } => {
                let mut sink = open_sink(&ledger, &key, name, daemon_label.as_deref())?;
                match from_frames {
                    Some(from) => {
                        if new_listing || sink.written == 1 {
                            sink.recorder.begin_listing();
                        }
                        for frame in read_frames(&from)? {
                            let records = sink.recorder.apply(&frame, &now())?;
                            sink.append(records)?;
                        }
                    }
                    None => {
                        let target = Target {
                            address: address.ok_or("--address is required to read a daemon")?,
                            root: root.unwrap_or_else(default_root),
                            issuer: issuer.ok_or("--issuer is required to read a daemon")?,
                            subject: subject.ok_or("--subject is required to read a daemon")?,
                        };
                        // Every connection opens with a fresh listing.
                        sink.recorder.begin_listing();
                        export_daemon(&mut sink, target, body, watch, seconds, until_stdin_eof)
                            .await?;
                    }
                }
                println!(
                    "{}: {} records appended, head {}",
                    ledger.display(),
                    sink.written,
                    sink.recorder.head()
                );
                Ok(())
            }
            Command::Append {
                ledger,
                key,
                resource,
                action,
                participant,
                participant_id,
                consent,
                content_digest,
                metadata,
            } => {
                let mut data = serde_json::json!({
                    "resource": resource.clone(),
                    "action": action,
                    "participant": participant,
                    "participantId": participant_id,
                    "consentBasis": consent,
                });
                if let Some(digest) = content_digest {
                    data["contentDigest"] = serde_json::Value::String(digest);
                }
                if let Some(text) = metadata {
                    let parsed: serde_json::Value = serde_json::from_str(&text)
                        .map_err(|e| format!("--metadata is not JSON: {e}"))?;
                    data["metadata"] = parsed;
                }

                let mut sink = open_sink(&ledger, &key, None, None)?;
                let record = sink.recorder.append_action(&now(), &resource, data)?;
                let id = record.id.clone();
                let seq = record.ledgerseq;
                sink.append(vec![record])?;
                println!(
                    "appended {id} at seq {seq}, signed, to {}",
                    ledger.display()
                );
                Ok(())
            }

            Command::ExportLogs {
                ledger,
                key,
                name,
                daemon_label,
                body,
                from_frames,
                address,
                issuer,
                subject,
                root,
                include_content,
                watch,
                seconds,
                until_stdin_eof,
            } => {
                export_logs(
                    ledger,
                    key,
                    name,
                    daemon_label,
                    body,
                    from_frames,
                    address,
                    issuer,
                    subject,
                    root,
                    include_content,
                    watch,
                    seconds,
                    until_stdin_eof,
                )
                .await
            }
            Command::Serve => diverge_ledger::server::serve().await,
            Command::Schema => {
                let schema = diverge_ledger::server::arguments::schema();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&schema).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            Command::Verify {
                ledger,
                pubkey,
                json,
            } => verify_cmd(&ledger, pubkey, json),
        }
    }
    .await;
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("diverge-ledger: {e}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn export_logs_daemon(
    sink: &mut Sink,
    target: Target,
    body: String,
    tool: &serde_json::Value,
    include_content: bool,
    watch: bool,
    seconds: Option<u64>,
    until_eof: bool,
) -> Result<(), String> {
    let (tx, mut rx) = mpsc::channel::<Item>(256);
    let reader = tokio::spawn(diverge_ledger::daemon::subscribe_logs(
        target,
        body,
        tx.clone(),
    ));
    let stop_tx = tx.clone();
    drop(tx);
    if watch {
        tokio::spawn(async move {
            let deadline = async {
                match seconds {
                    Some(s) => tokio::time::sleep(std::time::Duration::from_secs(s)).await,
                    None => std::future::pending().await,
                }
            };
            let eof = async {
                if until_eof {
                    let _ = tokio::task::spawn_blocking(|| {
                        for line in std::io::stdin().lock().lines() {
                            if line.is_err() {
                                break;
                            }
                        }
                    })
                    .await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                _ = deadline => {},
                _ = eof => {},
                _ = tokio::signal::ctrl_c() => {},
            }
            let _ = stop_tx.send(Item::Ended("stopped".into())).await;
        });
    }
    let mut failure = None;
    while let Some(item) = rx.recv().await {
        match item {
            Item::Log(frame) => {
                let records = sink.recorder.apply_logs(
                    tool,
                    std::slice::from_ref(&frame),
                    include_content,
                    &now(),
                )?;
                sink.append(records)?;
            }
            Item::Frame(_) => return Err("an events frame on a logs export".into()),
            Item::Ended(_) => break,
        }
    }
    if let Err(e) = reader.await.map_err(|e| e.to_string()).and_then(|r| r) {
        failure = Some(e);
    }
    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn export_logs(
    ledger: PathBuf,
    key: PathBuf,
    name: Option<String>,
    daemon_label: Option<String>,
    body: String,
    from_frames: Option<String>,
    address: Option<String>,
    issuer: Option<String>,
    subject: Option<String>,
    root: Option<PathBuf>,
    include_content: bool,
    watch: bool,
    seconds: Option<u64>,
    until_stdin_eof: bool,
) -> Result<(), String> {
    let body_value: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("--body is not JSON: {e}"))?;
    let tool = diverge_ledger::logs::tool_of(&body_value)?;
    let mut sink = open_sink(&ledger, &key, name, daemon_label.as_deref())?;
    match from_frames {
        Some(from) => {
            let text = if from == "-" {
                std::io::read_to_string(std::io::stdin()).map_err(|e| e.to_string())?
            } else {
                fs::read_to_string(&from).map_err(|e| format!("{from}: {e}"))?
            };
            let frames = diverge_ledger::logs::parse_all(&text)?;
            let records = sink
                .recorder
                .apply_logs(&tool, &frames, include_content, &now())?;
            sink.append(records)?;
        }
        None => {
            let mut request = body_value.clone();
            if watch {
                request
                    .as_object_mut()
                    .ok_or("--body must be a JSON object")?
                    .insert("watch".into(), serde_json::Value::Bool(true));
            }
            let target = Target {
                address: address.ok_or("--address is required to read a daemon")?,
                root: root.unwrap_or_else(default_root),
                issuer: issuer.ok_or("--issuer is required to read a daemon")?,
                subject: subject.ok_or("--subject is required to read a daemon")?,
            };
            export_logs_daemon(
                &mut sink,
                target,
                request.to_string(),
                &tool,
                include_content,
                watch,
                seconds,
                until_stdin_eof,
            )
            .await?;
        }
    }
    println!(
        "{}: {} records appended, head {}",
        ledger.display(),
        sink.written,
        sink.recorder.head()
    );
    Ok(())
}
