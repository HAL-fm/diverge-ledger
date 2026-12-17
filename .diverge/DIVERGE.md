---
{
  "type": "tool",
  "name": "diverge-ledger",
  "description": "Keeps a signed, hash-chained CloudEvents ledger of the daemon's events and tool logs, and verifies ledgers offline.",
  "schema": {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "Arguments",
    "description": "The arguments of a diverge-ledger tool template.",
    "type": "object",
    "properties": {
      "ledger_name": {
        "description": "The ledger's name: letters, digits, `-`, `_` or `.`, at most 128.\nIt is in every record's id and `source`. Absent is `diverge`.",
        "type": "string",
        "default": "diverge"
      },
      "daemon_label": {
        "description": "A label for the daemon, written in the genesis record only. Absent\nis none.",
        "type": [
          "string",
          "null"
        ],
        "maxLength": 128,
        "default": null
      },
      "directory": {
        "description": "The absolute path of the folder holding the ledger (`ledger.jsonl`)\nand its signing key (`ledger.key`, made on first use, owner-only).\nMount a volume here to keep both across redeploys. Absent is\n`/var/lib/diverge-ledger`, in the container's own disk.",
        "type": "string",
        "default": "/var/lib/diverge-ledger"
      },
      "tool_logs": {
        "description": "Which tools' logs `export_logs` may read: `\"none\"`, `\"any\"`, or a\nlist of tools by template and owner. The program declares the\n`logs` grant over exactly these and no more. Absent is `\"none\"`.",
        "$ref": "#/$defs/ToolLogs",
        "default": "none"
      },
      "include_content": {
        "description": "Record tool-log arguments, results, errors, URIs, notifications and\ncommand bodies, not only their SHA-256. They can hold secrets.\nAbsent is `false`.",
        "type": "boolean",
        "default": false
      }
    },
    "additionalProperties": false,
    "$defs": {
      "ToolLogs": {
        "description": "Which tools' logs may be read.",
        "anyOf": [
          {
            "description": "`\"none\"` or `\"any\"`.",
            "$ref": "#/$defs/Word"
          },
          {
            "description": "These tools and no others.",
            "type": "array",
            "items": {
              "$ref": "#/$defs/ToolRef"
            }
          }
        ]
      },
      "Word": {
        "description": "`none`: no tool's log. `any`: every tool's.",
        "type": "string",
        "enum": [
          "none",
          "any"
        ]
      },
      "ToolRef": {
        "description": "A tool, as Diverge names one for good: its template, and its owner.",
        "type": "object",
        "properties": {
          "template": {
            "description": "The tool template's id.",
            "type": "string",
            "minLength": 1
          },
          "owner": {
            "description": "`\"template\"` for a tool of scope `template`, or\n`{\"agent\":{\"template\":\u2026,\"index\":\u2026}}` for one agent's instance.",
            "$ref": "#/$defs/Owner"
          }
        },
        "additionalProperties": false,
        "required": [
          "template",
          "owner"
        ]
      },
      "Owner": {
        "description": "A tool's owner.",
        "anyOf": [
          {
            "description": "`\"template\"`.",
            "$ref": "#/$defs/TemplateWord"
          },
          {
            "description": "One agent: `{\"agent\":{\"template\":\u2026,\"index\":\u2026}}`.",
            "type": "object",
            "properties": {
              "agent": {
                "$ref": "#/$defs/AgentRef"
              }
            },
            "required": [
              "agent"
            ]
          }
        ]
      },
      "TemplateWord": {
        "description": "The word `template`.",
        "type": "string",
        "enum": [
          "template"
        ]
      },
      "AgentRef": {
        "description": "An agent: its template's id and its index.",
        "type": "object",
        "properties": {
          "template": {
            "type": "string"
          },
          "index": {
            "type": "integer",
            "format": "uint64",
            "minimum": 0
          }
        },
        "additionalProperties": false,
        "required": [
          "template",
          "index"
        ]
      }
    }
  },
  "memory": 134217728,
  "disk": 268435456,
  "mode": "lazy",
  "scope": "template"
}
---
# diverge-ledger

A signed, hash-chained CloudEvents ledger of what this daemon reports. Each
`export` records one complete `events list`: every edge (who talked to
whom, and how often) that is new or changed, and every edge the ledger held
that is no longer listed, as `absent`. Each record names the hash of the one
before it and is signed with an Ed25519 key of the ledger's own, so anyone
holding the public key can check, offline, that nothing was changed, dropped
or reordered. That holds against anyone without the signing key, not against
the ledger's keeper: whoever controls the volume at `directory` holds the key
and can rewrite and re-sign. Publish the public key and head hash elsewhere
to bind them.

## MCP tools

Agents see them as `diverge-ledger_<tool>`.

| tool | what it does |
|---|---|
| `export` | Records a fresh `events list` (pass no filter in 0.1: `absent` is only valid for an unfiltered listing; optional `body`, the request as `diverge run events list` takes it). One complete listing per call; nothing is kept open. |
| `export_logs` | Records one tool's log (`tool`: `{"template":…,"owner":…}`), each entry once. Only tools the `tool_logs` argument names. |
| `read_ledger` | Returns records as JSONL (`offset`, `limit`), with the public key and key id. |
| `verify` | Checks the chain, signatures and standings: this tool's own ledger, or one passed in as `ledger` (JSONL), under `public_key` when given. |

## What it records, and what it never does

- `events list` and, when the owner allows it, tool logs. Tool-log
  arguments, results and other content are recorded only as their SHA-256
  unless `include_content` is `true`. A SHA-256 is not a secret: short or
  guessable values, or a key someone suspects, can be confirmed by guessing.
- Do not name a tool that takes credentials as arguments (a keyring's
  `set_api_key`) in `tool_logs` with `include_content` `true`: the daemon's
  tool log keeps arguments as sent, so the credential would be copied in
  clear into the ledger.
- **Agent logs are never recorded**: they carry conversation content. The
  program holds no grant over agents at all.

## Who gets the tools

Every agent that declares this tool is served all its MCP tools, and can read
everything the tool can: the daemon's whole event graph (`export`, then
`read_ledger`) and every tool log `tool_logs` names. Declare it only on
agents you would let read all of that.

## Permissions it declares

- `{"events":["list"]}`, always.
- `{"tools":{"actions":["logs"],"within":…}}` over exactly the tools
  `tool_logs` names (`"any"`, or the list), and nothing when it is
  `"none"`, the default.

## Arguments

None carries a credential. The signing key is made in `directory` on first
use (`ledger.key`, owner-only). `read_ledger` and `verify` give out only its
public half, but the key is a file in `directory`, readable by whoever
controls that volume. A public key read through `read_ledger` proves
integrity only, not authorship: verify against a copy published elsewhere. Mount a volume at `directory`
to keep the ledger and its key across redeploys; without one, a redeployed
container starts a new ledger under a new key.

## Verifying elsewhere

Take the JSONL from `read_ledger` and run the CLI anywhere:

```bash
diverge-ledger verify ledger.jsonl --pubkey <public_key>
```

Image: `registry.diverge.network/joeberg/diverge-ledger`. Source and the CLI:
https://github.com/HAL-fm/diverge-ledger
