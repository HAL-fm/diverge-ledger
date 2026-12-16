//! The tool's arguments: what a tool template gives it, once, at `/register`.
//!
//! The JSON Schema of [`Arguments`] is the `schema` of the image's
//! `/.diverge/DIVERGE.md`; `diverge-ledger schema` prints it, and a test
//! fails if the document and the program ever disagree.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::sink::valid_name;

/// Where the ledger and its key are kept when the arguments do not say.
pub const DEFAULT_DIRECTORY: &str = "/var/lib/diverge-ledger";

fn default_ledger_name() -> String {
    "diverge".into()
}

fn default_directory() -> String {
    DEFAULT_DIRECTORY.into()
}

/// The arguments of a diverge-ledger tool template.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Arguments {
    /// The ledger's name: letters, digits, `-`, `_` or `.`, at most 128.
    /// It is in every record's id and `source`. Absent is `diverge`.
    #[serde(default = "default_ledger_name")]
    pub ledger_name: String,
    /// A label for the daemon, written in the genesis record only. Absent
    /// is none.
    #[serde(default)]
    #[schemars(length(max = 128))]
    pub daemon_label: Option<String>,
    /// The absolute path of the folder holding the ledger (`ledger.jsonl`)
    /// and its signing key (`ledger.key`, made on first use, owner-only).
    /// Mount a volume here to keep both across redeploys. Absent is
    /// `/var/lib/diverge-ledger`, in the container's own disk.
    #[serde(default = "default_directory")]
    pub directory: String,
    /// Which tools' logs `export_logs` may read: `"none"`, `"any"`, or a
    /// list of tools by template and owner. The program declares the
    /// `logs` grant over exactly these and no more. Absent is `"none"`.
    #[serde(default)]
    pub tool_logs: ToolLogs,
    /// Record tool-log arguments, results, errors, URIs, notifications and
    /// command bodies, not only their SHA-256. They can hold secrets.
    /// Absent is `false`.
    #[serde(default)]
    pub include_content: bool,
}

impl Default for Arguments {
    fn default() -> Self {
        serde_json::from_value(json!({})).expect("every member has a default")
    }
}

/// Which tools' logs may be read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ToolLogs {
    /// `"none"` or `"any"`.
    Word(Word),
    /// These tools and no others.
    Tools(Vec<ToolRef>),
}

impl Default for ToolLogs {
    fn default() -> Self {
        ToolLogs::Word(Word::None)
    }
}

/// `none`: no tool's log. `any`: every tool's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Word {
    None,
    Any,
}

/// A tool, as Diverge names one for good: its template, and its owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolRef {
    /// The tool template's id.
    #[schemars(length(min = 1))]
    pub template: String,
    /// `"template"` for a tool of scope `template`, or
    /// `{"agent":{"template":…,"index":…}}` for one agent's instance.
    pub owner: Owner,
}

/// A tool's owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Owner {
    /// `"template"`.
    Template(TemplateWord),
    /// One agent: `{"agent":{"template":…,"index":…}}`.
    Agent { agent: AgentRef },
}

/// The word `template`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TemplateWord {
    Template,
}

/// An agent: its template's id and its index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentRef {
    pub template: String,
    pub index: u64,
}

impl Arguments {
    /// Parse and check. A refusal names the member, and is what a person
    /// reads as the tool's start error.
    pub fn parse(value: Value) -> Result<Arguments, String> {
        let arguments: Arguments = serde_json::from_value(value).map_err(|e| {
            let text = e.to_string();
            // An untagged enum's error names no member; say which.
            if text.contains("enum ToolLogs") {
                "tool_logs: \"none\", \"any\", or a list of tools, each {\"template\":…,\"owner\":\"template\" or {\"agent\":{\"template\":…,\"index\":…}}}".to_string()
            } else {
                text
            }
        })?;
        arguments.validate()?;
        Ok(arguments)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !valid_name(&self.ledger_name) {
            return Err("ledger_name: use 1 to 128 letters, digits, '-', '_' or '.'".into());
        }
        if let Some(label) = &self.daemon_label
            && (label.chars().count() > 128 || label.chars().any(char::is_control))
        {
            return Err("daemon_label: at most 128 characters, none a control character".into());
        }
        if !self.directory.starts_with('/') || self.directory.split('/').any(|part| part == "..") {
            return Err("directory: an absolute path, with no '..'".into());
        }
        if let ToolLogs::Tools(tools) = &self.tool_logs {
            if tools.is_empty() {
                return Err("tool_logs: an empty list; say \"none\" instead".into());
            }
            if tools.iter().any(|t| t.template.is_empty()) {
                return Err("tool_logs: a tool's template is empty".into());
            }
        }
        Ok(())
    }

    /// Whether `export_logs` may read `tool`'s log.
    pub fn may_read_logs_of(&self, tool: &ToolRef) -> bool {
        match &self.tool_logs {
            ToolLogs::Word(Word::None) => false,
            ToolLogs::Word(Word::Any) => true,
            ToolLogs::Tools(tools) => tools.contains(tool),
        }
    }

    /// The grants the program declares at `/register`, as JSON: `list` over
    /// the events, always, and `logs` over the tools `tool_logs` names.
    /// Nothing over agents: agent logs carry conversation content and are
    /// never recorded.
    pub fn permissions(&self) -> Vec<Value> {
        let mut grants = vec![json!({"events": ["list"]})];
        match &self.tool_logs {
            ToolLogs::Word(Word::None) => {}
            ToolLogs::Word(Word::Any) => {
                grants.push(json!({"tools": {"actions": ["logs"], "within": "any"}}))
            }
            ToolLogs::Tools(tools) => {
                grants.push(json!({"tools": {"actions": ["logs"], "within": {"tools": tools}}}))
            }
        }
        grants
    }
}

/// The JSON Schema of the arguments, as `DIVERGE.md` states it.
pub fn schema() -> Value {
    serde_json::to_value(schemars::schema_for!(Arguments)).expect("a schema is JSON")
}
