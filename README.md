# diverge-ledger

[![ci](https://github.com/HAL-fm/diverge-ledger/actions/workflows/ci.yml/badge.svg)](https://github.com/HAL-fm/diverge-ledger/actions/workflows/ci.yml)

A provenance ledger for [Diverge](https://github.com/divergenetwork/Diverge)
daemon events and tool logs: it exports them as [CloudEvents 1.0](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/spec.md),
hash-chains them, and signs each record, so anyone you give the ledger to
can check it offline, without the daemon. A ledger proves its history was
not changed after signing **by anyone without the signing key**. Its keeper,
or whoever controls the volume the key lives on, can rewrite or cut it short
and re-sign. To bind them, publish the public key and the head hash
somewhere they cannot rewrite.

Status: early (0.1.0). Built against Diverge 1.0.5 (`diverge-sdk` pinned
to `=1.0.5`), and exercised against a live daemon: a 50-record ledger over
four event edges and one tool log's six calls, verified offline against its
published key, with `verify` agreeing with `diverge run events list` edge
for edge. See [Limitations](#limitations) for what that does and does not
cover.

The CLI's daemon path is the one exercised. It also runs as a Diverge tool image
(`diverge-ledger serve`), described under [As a Diverge tool](#as-a-diverge-tool);
that mode has not yet run on a live daemon.

## What Diverge records, and what this adds

A Diverge daemon keeps an *event graph* in Postgres. In Diverge an
**event** is one edge of that graph:

```json
{"id": 7,
 "sender":   {"kind": "account", "issuer": "https://issuer.example", "subject": "alice"},
 "receiver": {"kind": "agent", "template": "<template id>", "index": 1},
 "count": 3}
```

The daemon records an occurrence when a message is enqueued to an agent,
an MCP tool call goes into a tool, or an MCP resource is read. The first
occurrence adds the edge with `count: 1`; later ones raise the count. As
the SDK's own documentation puts it, the graph says that an exchange
happened and how often, **never what it carried**: no body, no arguments,
no result, and **no time**. An edge is removed when its sender or its
receiver is deleted.

`events list` (the `diverge run events list` request) lists the edges and,
with `--watch`, keeps sending every edge added, every count raised
(`changed`) and every edge removed (`removed`).

The graph is the daemon's own record. It carries no hashes and no
signatures, and whoever administers the daemon's database can change it.
`diverge-ledger` does not change that. It adds a second record, kept
outside the daemon, of what the daemon *reported* and when this tool saw
it, in a form a third party can check for tampering by anyone who does not
hold the ledger's signing key (see [Trust model](#trust-model)).

## Design

Each ledger is a JSONL file: one CloudEvent per line.

```json
{"specversion":"1.0","id":"demo-5","source":"urn:diverge-ledger:demo",
 "type":"io.github.diverge-ledger.edge.superseded","subject":"edge:1",
 "time":"2026-12-15T11:00:01.000Z","datacontenttype":"application/json",
 "data":{"change":"changed","standing":"superseded",
         "edge":{"id":1,"sender":{…},"receiver":{…},"count":2},
         "previous_count":1,"supersedes":"demo-1"},
 "ledgerseq":5,"ledgerprev":"sha256:…",
 "ledgersig":{"alg":"Ed25519","kid":"…","key":"<base64>","sig":"<base64>"}}
```

- **Chain.** `ledgerseq` counts from 0. `ledgerprev` is `sha256:` and the
  hex SHA-256 of the previous record's *content*. The content is the
  record without `ledgersig`, written as canonical JSON: compact, with
  every object key sorted at every depth. This is the same rule Diverge
  uses for its template ids. The first record names 64 zeros.
- **Signature.** Ed25519 over the same content bytes, so it covers the
  sequence number, the previous hash and the data. Every record carries
  the public key and its key id; the whole ledger uses one key.
- **Time** is when the ledger tool observed the frame, not when the
  exchange happened. Diverge events carry no time.

### Record types and standings

| `type` | `data.standing` | meaning |
|---|---|---|
| `…ledger.genesis` | | first record: ledger name, daemon label, Diverge version |
| `…ledger.edge.observed` | `current` | an edge seen for the first time |
| `…ledger.edge.superseded` | `superseded` | the edge again with its count raised; `supersedes` names the record it replaces, `previous_count` the count before |
| `…ledger.edge.revoked` | `revoked` | the daemon sent `removed`: the edge's sender or receiver was deleted |
| `…ledger.edge.absent` | `absent` | a fresh complete listing no longer has an edge the ledger held as live: it went while nothing was watching |
| `…ledger.listed` | | the daemon said the listing is whole |
| `…ledger.closed` | | the export ended, with why |
| `…ledger.action` | | something a client did — a person or an agent through a console — stated by the caller, not observed from a daemon |

The genesis's `daemon` label is `--daemon-label`, which is optional and
written only there. Without it the genesis records `"daemon": null`, so
pass it for a ledger you intend to share: two ledgers with a null origin
are otherwise indistinguishable.

Superseded and revoked are kept apart on purpose. A superseded record was
replaced by a later state of the same edge, and the edge still exists. A
revoked edge is gone, and with it every earlier record of it. `absent`
is separate from `revoked` because the ledger did not see the removal. It
only saw that the edge was missing later.

The ledger is append-only. An earlier record is never rewritten; a later
record says what became of it. A frame that repeats what the ledger
already holds adds nothing. If a count ever goes down, or an edge's
parties change, the record is marked with `anomaly`, and `verify`
reports it as a warning. The daemon says neither can happen.

## Install

```bash
cargo build --release
# target/release/diverge-ledger
```

## Use

```bash
# 1. A ledger key of its own (owner-only file, never overwritten)
diverge-ledger keygen --out ledger.key
diverge-ledger pubkey --key ledger.key        # base64 public key, to publish

# 2a. From a daemon, as an identity signed in on this host (see Diverge's
#     own login). Snapshot once:
diverge-ledger export --ledger demo.jsonl --key ledger.key --name demo \
  --address <daemon-host>:14980 --issuer <issuer> --subject <subject>

#     Or keep watching and record changes as they come, for an hour:
diverge-ledger export --ledger demo.jsonl --key ledger.key --name demo \
  --address <daemon-host>:14980 --issuer <issuer> --subject <subject> \
  --watch --seconds 3600

# 2b. From frames printed by the CLI, or captured earlier:
diverge run events list --watch | diverge-ledger export --ledger demo.jsonl \
  --key ledger.key --name demo --from-frames -

# 2c. A client's own action, signed into the same chain. This is the one
#     record the ledger makes from something other than a daemon frame:
#     the caller states what was done and where.
diverge-ledger append --ledger demo.jsonl --key ledger.key \
  --resource mesh://ledger --action open \
  --participant human --participant-id local-user --consent explicit_user_action

# 3. Verify offline, anywhere, with the published public key
diverge-ledger verify demo.jsonl --pubkey <base64 public key>
diverge-ledger verify demo.jsonl --pubkey pubkey.txt --json
```

Exporting again into an existing ledger continues its chain. First it
checks that the ledger still verifies under the same key, and refuses to
append if it does not. Every daemon connection starts with a fresh
listing, so edges that disappeared in between are recorded as `absent`.
With `--from-frames`, pass `--new-listing` when the frames begin a fresh
listing.

The account needs the `list` grant over events; without it the daemon
answers `forbidden` and nothing is recorded.

`verify` exits non-zero on the first failure and names the line. On
success it prints the key, the head hash and each edge's standing at the
end of the ledger.

## Tool logs

Besides the event graph, a Diverge daemon keeps a log per tool: every
call and resource read it routed into the tool, with the caller the
daemon attested and the time the daemon kept each entry. One request,
`logs`, reads it (`diverge run logs '<body>'`). Reading a tool's
log needs the `logs` grant over tools. A log is removed with its
subject, and a tool is deleted as soon as no agent has it, so a log is
best exported while the tool still exists.

`export-logs` records one tool's log into the **same** ledger as the
events, in the same hash chain and under the same key. One chain keeps
the order in which this tool observed everything, events and log entries
alike, and leaves one head hash to publish. A parallel ledger would need
its own head and could not show that order.

```bash
# from a daemon
diverge-ledger export-logs --ledger demo.jsonl --key ledger.key \
  --body '{"of":{"type":"tool","template":"<tool template id>","owner":"template"}}' \
  --address <daemon-host>:14980 --issuer <issuer> --subject <subject>

# keep recording new entries for an hour
diverge-ledger export-logs --ledger demo.jsonl --key ledger.key --watch --seconds 3600 \
  --body '{"of":{"type":"tool","template":"<tool template id>","owner":"template"}}' \
  --address <daemon-host>:14980 --issuer <issuer> --subject <subject>

# from frames printed by the CLI; --body only names the tool
diverge run logs '{"of":{"type":"tool","template":"<tool template id>","owner":"template"}}' \
  | diverge-ledger export-logs --ledger demo.jsonl --key ledger.key --from-frames - \
      --body '{"of":{"type":"tool","template":"<tool template id>","owner":"template"}}'
```

Each entry becomes one record of type
`io.github.diverge-ledger.tool_log.<entry type>`, for example
`…tool_log.call` or `…tool_log.call_result`. Its `data` holds:

- `tool`: the tool, by template and owner;
- `entry`: `logs_index`, `created` (the daemon's time for the entry),
  `type`, and who and what: `caller`, the called `name`, the `call` or
  `read` an answer belongs to, and lifecycle details;
- `entry_sha256`: the digest of the whole entry as the daemon reported
  it;
- `content_sha256`: the digest of each content member;
- `content_included` and `content_omitted`.

**Content is left out by default.** A tool log keeps call arguments, call
and read results, errors, resource URIs, notifications and the bodies of
requests the tool sent the daemon, and any of these can hold secrets or
personal data. By default the ledger keeps only their SHA-256 digests,
taken over canonical JSON. Someone who holds the content can later show
that it matches. `--include-content` records the content itself; use it
only for ledgers that will not be shared more widely than the log.

An entry already recorded is skipped when it is read again, so
overlapping reads and watches add nothing twice. If the same
`logs_index` comes back with different contents, the export stops,
because a log entry never changes.

`verify` checks tool log records too. It checks that the type matches
the entry type and the subject names the entry. It checks that each
entry of a tool is recorded once, and that recorded content matches its
digest while omitted content is absent. It pairs each call or read with
its answer. It lists every call and read with the tool, the caller, the
daemon's time, and the answer and its time. With `--json` the same list
is under `tool_calls`.

Agent logs and command logs use the same `logs` request but are not
recorded yet. Agent logs carry conversation content.

## Trust model

What a verified ledger proves:

- **Integrity and order.** No record was altered, removed from the
  middle, inserted or reordered since it was signed.
- **Authorship, if the key is trusted.** If the verifier got the public
  key from a source it trusts (published by the ledger's keeper, say),
  the records were written by the holder of that key. Without
  `--pubkey`, `verify` checks only that the ledger is consistent with the
  key written inside it, and says so in a warning.
- **Standings follow from the records.** Superseded, revoked and absent
  are checked against the ledger's own history.
- **For tool log entries: which tool, by whom, and when the daemon
  kept the entry,** as the daemon reported them, and how each call or
  read was answered. Where content was recorded, it matches its digest.

What it does not prove:

- **That the keeper did not rewrite it.** Integrity holds against everyone
  but the key holder. Whoever holds the signing key (in the tool image,
  whoever controls the volume at `directory`) can rewrite any record, re-sign
  every record after it, and the result verifies. The only way to bind the
  keeper is out of band: publish the public key, and from time to time the
  head hash and record count, somewhere the keeper cannot rewrite (a signed
  note, a public timestamp, a commit in a repository others mirror). A
  verifier that takes the key from the same place as the ledger, such as a
  `read_ledger` answer, learns that the ledger is consistent, not who wrote it.
- **That the daemon told the truth.** The ledger records what the daemon
  reported to this client. A daemon that lies, or leaves edges out, gives
  a faithfully signed record of the lie. The ledger makes later changes
  to *the exported history* detectable; it does not make the daemon's
  record authoritative.
- **That nothing was left out at the end.** Cutting records off the tail
  leaves a shorter chain that still verifies. To detect that, publish
  the head hash (and the record count) somewhere the ledger's keeper
  cannot rewrite, for example a signed note or a public timestamp.
- **When something happened on the daemon, for events.** Event records
  carry observation times, because events carry no time. Tool log
  records carry the daemon's own `created` time for each entry, which
  is still the daemon's word.
- **Completeness between observations.** Without `--watch`, changes
  between two snapshots are visible only as their net effect, and a
  removal only as `absent`.
- **Anything about content.** Events carry no message bodies, so neither
  does the ledger. Tool log content is left out by default. A digest
  shows that content matches only to someone who has the content. For
  short or guessable content, a digest can be checked by guessing, so
  treat digests of sensitive values as sensitive too.
- **That a tool log is complete.** Entries the exporter never read are
  missing. A gap in `logs_index` can mean entries were filtered,
  skipped by a `last` or `count`, or never exported; the verifier does
  not treat gaps as failures.

The ledger signing key is separate from any Diverge identity. Keep it
private; anyone holding it can write a ledger that verifies under it.

### Ed25519 and Diverge's ML-DSA-87 keys

Diverge 1.0.5 identity keys are ML-DSA-87 (FIPS 204), a post-quantum
signature scheme. They *could* sign ledger records, and that would tie a
ledger to an identity the daemon and its issuer already know. This
version uses Ed25519 instead, for three reasons:

1. The SDK keeps an identity's private key for the handshake and proofs
   to the issuer and offers no general signing operation. Using it would
   mean reading the key file directly.
2. An identity key is bound to its refresh token and replaced when it is
   lost or rekeyed. A ledger key should outlive that, because old
   records must stay verifiable under the key that signed them.
3. ML-DSA-87 signatures are about 4.6 KB and public keys about 2.6 KB,
   against 64 and 32 bytes for Ed25519. On a long ledger that adds up.

The signature block names its `alg`, so an ML-DSA-87 option can be added
later without changing the record shape. Note that Ed25519 is not
post-quantum.

## As a Diverge tool

The same binary is the program of a Diverge tool image. `diverge-ledger
serve` is the image's entrypoint: an HTTP server on the container's
loopback, at `$PORT` or 8080, answering the container contract.

- `POST /register`, once: validates the arguments (a refusal names the
  member and is the tool's start error), makes the ledger folder and key,
  and answers the grants the program holds. A second registration is
  `409 {"kind":"registered"}`.
- `/mcp`: an MCP server over Streamable HTTP, up before registration,
  whose `initialize` names it `diverge-ledger`. Agents see its tools as
  `diverge-ledger_<tool>`. Sessions never time out.

| MCP tool | what it does | needs the daemon |
|---|---|---|
| `verify` | Chain, signatures and standings of a ledger: the tool's own (no parameters), or JSONL passed as `ledger`, under `public_key` (base64) when given. A ledger that fails answers `{"verified": false, "error": …}`. | no |
| `export` | One complete `events list` (optional `body`, the request as `diverge run events list` takes it) into the tool's ledger; edges no longer listed are recorded `absent`. Pass no filter in 0.1: see [Absent and filtered listings](#absent-and-filtered-listings). Never held open. | yes |
| `export_logs` | One tool's log (`tool`: `{"template":…,"owner":…}`) into the ledger, each entry once, digests only unless `include_content`. Only tools `tool_logs` names. | yes |
| `read_ledger` | A page of records as JSONL (`offset`, `limit` up to 5000), with the public key and key id, to verify anywhere. | no |

### How the tool reaches the daemon's data

This was the open question, and the specification answers it. A tool's
program may open the daemon protocol through the container proxy, at
`ws://127.0.0.1:80/daemon` (`diverge_sdk::container_proxy::inside::Client::daemon`),
and is served there under **exactly the grants it declared** in its
`/register` answer, with no credential (Diverge 1.0.5 specification, Images
→ Program → Permissions, and Images → Proxy → Daemon). The fifteen grant
kinds include `events`, whose one action `list` permits `events list`, and
`tools`, whose actions include `logs`. So the program declares:

- `{"events":["list"]}`, always;
- `{"tools":{"actions":["logs"],"within":"any"}}` when `tool_logs` is
  `"any"`, or `"within":{"tools":[…]}` over exactly the tools it lists, and
  nothing over tools when it is `"none"` (the default);
- **nothing over agents.** Agent logs carry conversation content and are
  never recorded.

Then `export` and `export_logs` run the same `events list` and `logs`
requests the CLI runs, on the proxy's connection instead of a dialled one.

The gaps that remain are about what a live daemon does, not what the
contract allows:

- The specification leaves what each action permits to the reference
  daemon. Its source (upstream `diverge-daemon`, `judge/events.rs` and
  `serve/events/list.rs`, read at commit 4b126beaa) judges a container by
  the grants its program declared, and a grant over the events "names
  nothing and reaches no narrower than the whole": holding `list` lists
  the daemon's whole graph, filtered only by the request's own filter. That
  is read from source, not yet seen on a live 1.0.5 daemon.
- Each `export` is one complete listing, not a held-open watch, so changes
  between exports are seen as their end state. Call `export` on a schedule
  (an agent with the example `alarm` tool, say) for a steady record.
- The key and the ledger live in the `directory` argument. Without a volume
  mounted there, a redeployed container starts a new ledger under a new
  key. The tool gives out only the key's public half, but the key is a file
  in `directory`, readable by whoever controls that volume or the provider
  host. A public key read through `read_ledger` proves integrity only, not
  authorship: publish it elsewhere and verify against that copy.

### Who gets the tools

Every agent that declares this tool is served all four of its MCP tools, and
can read everything the tool can: `export` followed by `read_ledger` hands
it the **whole event graph** of the daemon (who talked to whom, for every
account and agent), and `export_logs` hands it every tool log `tool_logs`
names, whether or not that agent could read them itself. Declare it only on
agents you would let read all of that. Limiting `export` and `read_ledger`
to clients is planned for 0.2.

### Arguments

All optional; `{}` is a whole template. None is a credential.

| argument | default | meaning |
|---|---|---|
| `ledger_name` | `diverge` | In every record's id and `source`. |
| `daemon_label` | none | Written in the genesis only. |
| `directory` | `/var/lib/diverge-ledger` | Holds `ledger.jsonl` and `ledger.key`. Mount a volume here. |
| `tool_logs` | `"none"` | `"none"`, `"any"`, or a list of `{"template":…,"owner":…}`. Sets the `logs` grant. |
| `include_content` | `false` | Record tool-log content, not only digests. |

**Do not point `tool_logs` at a tool that takes credentials as arguments**
(a keyring's `set_api_key`, say) with `include_content: true`. The daemon's
tool log keeps a call's arguments as they were sent, so the credential would
be copied in clear into a ledger meant to be handed out. Even with the
default digests, a SHA-256 of a key lets anyone who has a guess confirm it.
Leave such tools out of `tool_logs`.

### The image

Published as `registry.diverge.network/joeberg/diverge-ledger` (not yet
released).

`Containerfile` and `.diverge/` sit beside `Cargo.toml` at the repository
root, so the upstream release workflow fits with `FOLDER` set to `.`. Base
images are pinned by digest (the same ones local-llm-keyring pins), the
build is `--locked`, and both are multi-platform, so the workflow's
linux/amd64 and linux/arm64 builds use the same file. `.diverge/DIVERGE.md`
is generated from the program's own schema and copied whole, so every
platform ships it byte for byte:

```bash
cargo build && python3 scripts/gen_diverge_md.py   # after changing the arguments
cargo test                                         # tests/diverge_md.rs checks it matches
podman build -f Containerfile .                    # or: diverge run images build
```

### Testing it on your own machine

Be the proxy yourself:

```bash
PORT=8080 diverge-ledger serve &
curl -sS -H 'content-type: application/json' localhost:8080/register -d '{"arguments":{"directory":"/tmp/ledger"},"template":"'$(printf '0%.0s' {1..64})'","owner":"template","image":{"digest":"sha256:'$(printf '0%.0s' {1..64})'"},"kind":"tool"}'
# {"permissions":[{"events":["list"]}]}
curl -sS -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' localhost:8080/mcp \
  -d '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"me","version":"0"}}}'
# data: {..."serverInfo":{"name":"diverge-ledger",...}}
```

`verify` and `read_ledger` work here. `export` and `export_logs` answer
that the container proxy cannot be reached, and write nothing.

### Still to test on a live Diverge 1.0.5 installation

None of these has run yet:

1. Build the image: `diverge run images build` (diverge-development §5),
   and check `diverge run images read --info` shows the document.
2. Make a tool template from it with `{}`, give a test agent the tool
   (`agents edit`, §6), and check the tool starts: registration accepted,
   prefix `diverge-ledger`, `permissions` on its list item show
   `[{"events":["list"]}]`.
3. `tools connect call-tool` `export`: records appended, the head moves;
   a second `export` after an agent is messaged records the changed edge,
   and one after an agent is deleted records an `absent` edge.
4. `read_ledger`, then `diverge-ledger verify` the JSONL on another
   machine under the public key.
5. With `tool_logs` naming one tool: `export_logs` records its calls;
   one not named is refused. With `"none"`, check the daemon refuses a
   `logs` request outright (the program holds no grant).
6. Mount a volume at `directory`, redeploy, and check the ledger continues
   under the same key.
7. Steps 7 to 9 of diverge-development (registry repository, trusted
   publisher, release workflow) to publish at
   `registry.diverge.network/joeberg/diverge-ledger` (namespace `joeberg`,
   registry repository `diverge-ledger`, workflow `FOLDER` `.`). The
   workflow is in this repository; see "Release" below.

### Release

Releases go to `registry.diverge.network/joeberg/diverge-ledger` as one
multi-platform image (`linux/amd64` and `linux/arm64`), by hand only
(`workflow_dispatch`; no tag or push publishes), through a registry trusted
publisher with GitHub OIDC (`id-token: write`). No registry secret is stored
here. The workflows are Diverge's own, from
`diverge-skills/diverge-development/assets/github/`, the same ones
local-llm-keyring uses:

| file | what it is |
|---|---|
| `.github/workflows/release-diverge-ledger.yml` | run by hand; names the image, its folder (`.`) and the namespace (`joeberg`) |
| `.github/workflows/release-image.yml` | the release itself: version, build per platform, publish |
| `.github/actions/sign-in/action.yml` | signs `docker` in to the registry as this repository |
| `.github/scripts/diverge_version.py` | reads the Diverge version the image is built for from `diverge-sdk` |

A release tags `:<version>` (the `version` in `Cargo.toml`) and `:latest`,
and states `diverge_version` as the exact `diverge-sdk` version (`1.0.5`).

One-time setup, by the owner of the `joeberg` namespace: create the public
registry repository `joeberg/diverge-ledger`, and add this GitHub repository
as its trusted publisher by its numeric ids
(`gh api repos/HAL-fm/diverge-ledger --jq '{owner_id: .owner.id, repository_id: .id}'`).
Then each release: raise `version` in `Cargo.toml`, commit `Cargo.lock`, and
`gh workflow run release-diverge-ledger.yml`.

## Absent and filtered listings

`absent` means "the ledger held this edge as live, and a complete listing
did not include it". That is only true of an **unfiltered** listing. In 0.1,
both `export` (its `body`) and the CLI (`--body`, live or `--from-frames`)
take any `events list` request, filter included, and still record every
live edge the filtered listing left out as `absent`, which verifies but is
false. Do not pass a filtered request in 0.1; use the default `{}`. Refusing
a filter, or not recording `absent` for one, is planned for 0.2.

## Known limitations (planned for 0.2)

- **A torn last line after a crash.** Records are appended line by line. A
  crash in the middle of a write leaves a partial last line, after which the
  ledger does not read and nothing more is appended to it until that line is
  removed by hand. Planned: drop and record an unparseable final line on
  open, or append each batch in one write.
- **No lock for concurrent CLI writers.** The tool server writes under one
  lock, but two CLI processes recording into the same file both append from
  the same head and fork the chain, which then fails to verify. Run one
  writer per ledger file. Planned: `flock` in the CLI.
- **No key continuity.** There is no key rotation, and a lost key ends that
  ledger. A new key starts a new genesis with nothing linking it to the old
  ledger, so a reader cannot tell a fresh start from an abandoned ledger.
  Planned: an optional link to the previous key and head in the genesis.
- **Unsalted content digests.** Tool-log content is recorded as a plain
  SHA-256 of its canonical JSON. A SHA-256 is not a secret: short or
  guessable values (a model name, yes or no, a key someone suspects) can be
  confirmed by guessing.
- **Timestamps are the keeper's clock.** Event records carry the time this
  program saw them, by the clock of the machine or container it runs on, so
  the keeper can set them as freely as it can rewrite the ledger.
- **Who gets the tools.** Every agent that declares the tool image can read
  the whole event graph and the tool logs `tool_logs` names (see
  [Who gets the tools](#who-gets-the-tools)). Planned: limit `export` and
  `read_ledger` to clients, by the caller the daemon attests.
- **`absent` on filtered listings** (see
  [Absent and filtered listings](#absent-and-filtered-listings)). Planned:
  refuse a filter, or record no `absent` for one.

## Limitations

- `events list` and tool logs are recorded. Agent logs and command
  logs are not.
- One signing key per ledger; no key rotation.
- **Exercised against a live daemon** on Diverge 1.0.5 (`diverge-sdk`
  1.0.5): the dial, ML-DSA-87 handshake, `events list` and `logs` clients
  read the daemon's own event graph and a real tool log, and `verify`
  agrees with `diverge run events list` edge for edge — counts included —
  with every tool call paired to its answer. Frame parsing, recording,
  chaining, signing and verification are also covered by fixture frames in
  the form the CLI prints. Coverage is one daemon, one tool log and a
  single snapshot plus a one-shot log read; `--watch` over a long run, a
  multi-platform provider and ledgers past a few dozen records are not yet
  exercised.
- The tool image (`serve`) is tested over HTTP as the proxy would call it,
  but not yet on a live daemon: see
  [Still to test](#still-to-test-on-a-live-diverge-105-installation).
- Verification is by this program only. The canonical form is simple
  enough to reimplement, but no second implementation exists yet.

## License

Apache-2.0. Diverge itself is MIT.

## Example

`examples/demo.jsonl` is a ledger built from the fixture frames in
`tests/fixtures/`, signed with a throwaway key whose public half is
`examples/demo.pub`:

```bash
diverge-ledger verify examples/demo.jsonl --pubkey examples/demo.pub
```
