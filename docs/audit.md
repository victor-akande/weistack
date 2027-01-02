# Audit log

WeiStack keeps one audit log: a record of every request it answers and
every change it makes on its own, in order, hash-chained so that edits
show. `weistack audit` and `GET /_weistack/audit` read it.

## What is recorded

One event per request, whatever its outcome: allowed, denied by IAM,
refused (a quota, the data limit, an injected fault, an agent's rate
limit, the host guard, a call that waits for a person's approval), or
failed. Requests to the admin API (`/_weistack/...`) are recorded too,
reading the audit log included. WeiStack records events of its own as
well, of kind `system`:

| Operation | When |
| --- | --- |
| `audit.started` | A new log starts: the first start of a data directory, or the first start after upgrading from a release without a log (v0.4 and before) |
| `audit.recovered` | A start found the last record cut short by a crash, and cut it off; the detail says how many bytes |
| `audit.pruned` | Retention deleted old segments; the detail names the first event kept and the hash it chains to |
| `audit.restored` | The first start after `weistack restore`; the detail names the archive and its `audit_last_seq` |
| `audit.anchored` | A start with `-persist` found a log with no anchor (written by v0.5.0, or after `POST /_weistack/reset` cleared the state) and anchored it; the detail names the last event found |
| `audit.lost` | A start with `-audit-accept-loss` found the log deleted, cut or rewritten since WeiStack last wrote it; the detail names the anchor, the last event found and why |
| `agent.suspended` | An [agent](agents.md) was suspended: by the administrator (`weistack agent suspend`) or by the breaker after too many denials (`-agent-trip`); the detail says which and why. Its sessions are refused until it resumes |
| `agent.resumed` | A suspended agent was resumed |
| `agent.revoked` | An agent was revoked: its user and key are gone, and its sessions run until `retire_at` |
| `agent.retired` | A revoked agent's agency, and the policies made for it, were deleted, once its last session expired (or at once with `--now`) |
| `bucket.adopting` | The administrator is about to adopt an OBS bucket made without a known key (`weistack obs adopt`); the detail names the bucket and the account. It is written before anything changes. The `AdoptBuckets` request it links to says who asked, and status 200 that the bucket was adopted |
| `approval.requested` | A call that an approval rule names was held back, and waits for a person |
| `approval.approved`, `approval.denied` | A person decided. `approval.approved` is on disk before the approval counts |
| `approval.used` | An approved call was let through. It is on disk before the call runs, and an approval is used once |
| `approval.expired` | Nobody decided, or nobody sent the approved call again, in time |
| `approval.invalidated` | An approval ended unused: the rules changed or cannot be read, what the call acts on changed, its agent was stopped, or the clock was set back; `approval.reason` says which |
| `approval.unavailable` | The record of the approval rules is missing or damaged, so nothing can be approved until it is repaired; the detail names the file and what to do |
| `approval.rules_changed` | New approval rules were applied; the detail has their number and SHA-256, and when. The command writes the rules, and the server records them here, at its next start if it was not running |
| `approval.authority_reset` | Every approval rule was removed with `weistack approvals init -reset`; the detail says when |
| `approval.mode_changed` | The first passkey was made: from now on only a passkey approves |
| `passkey.invited`, `passkey.enrolled` | A code to make a passkey was given out; a passkey was made with it. The detail has its ID, its name and whose it is |
| `passkey.suspended` | A passkey may have been copied, and approves no more |
| `passkey.revoked`, `passkey.recovered` | One passkey was removed; all were, for a new one |
| `admin.reset` | `POST /_weistack/reset`; the detail names the reset's backup, the transitions it cancelled and, if any, how many stored items had no data left to back up |

An event holds:

- `seq`, its place in the log (1, 2, 3 ... never reused), `time` (when the
  request arrived) and `recorded` (when it was written);
- `kind`: `api`, `admin` or `system`;
- `region`, `project_id`, `account_id`;
- `actor`: who, as WeiStack knows them: the user, agency session or
  administrator, its ID (`user_id`, `principal_id`), the principal URN,
  the access key ID, the source address and user agent. The
  administrator's keys belong to the account's root user, so its ID is
  the root user's, as IAM lists it (events v0.5.0 wrote have none: its
  URN, `weistack::<account-id>:administrator`, names the account). `verified` is `true` only when WeiStack checked the
  signature or token: under `-iam=accept` (the default) the identity is
  only what the client claimed;
- `op`: the service, the operation (`CreateVpc`), the IAM actions
  checked, the resource, the method and path (never the query string);
- `result`: the status, the error code, the bytes sent and the latency;
- `decision`: `allowed`, `denied`, `refused` or `not_checked`, what
  decided (a policy, the administrator, a quota ...) and why. A request
  no authorization ran for (no route, an operation WeiStack does not
  emulate, `/_weistack/health`) is `not_checked`; v0.5.0 recorded such
  requests with an empty decision, which means the same. What decided is
  in `by` (see [Decision sources](#decision-sources)). `approval` is the
  ID of the approval a call waits for, or was let through by;
- `links`: the request ID (`X-Request-Id`) and the W3C trace and span
  IDs, which tie the event to WeiStack's own log and to your traces;
- `agent`, only for a call made through [`weistack mcp`](agents.md#connect-an-mcp-client):
  `mcp_call` (the tool call's JSON-RPC ID), `reason` (why the agent says
  it made the call) and `client` (the MCP client's name and version).
  These are what the client says, like the user agent; who made the call
  is `actor`, from the signature. Anything in `reason` that looks like a
  secret (a value after `password=` or `token:`, a long run of key-like
  characters) is replaced by `HIDDEN_DUE_TO_SECURITY_REASONS`. CTS does
  not show them: Huawei's traces have no such fields. Events written
  before v0.6 have none;
- `approval`, only on the `approval.*` events: its `id`, `state` and
  `digest` (tells one request from another: a keyed hash of the request
  and who sent it, with a key that is new at every start), the `rules` that named the call, its service,
  method and path, the resources (`targets`), who asked, and the reason
  it ended;
- `request` and `response`: the JSON bodies with every secret field
  replaced by `HIDDEN_DUE_TO_SECURITY_REASONS`, when they are kept (below);
- `prev_hash` and `hash`: the chain.

**Secrets are never recorded.** No raw body, query string or header is
stored: not passwords, secret keys, tokens, security tokens, private
keys, secret values or object data.

### Decision sources

| `by` | Decided by |
| --- | --- |
| `administrator` | The administrator's keys, which may do anything |
| `all_permissions` | A caller that holds every permission: the root user, or a member of the admin group |
| `policy` | An identity policy or permission; `policy` and `statement` name it |
| `session_policy` | The session policy of temporary credentials |
| `grant` | A resource-based permission (a KMS grant) |
| `self` | A user acting on what is its own: reading itself (its details, groups or projects), or its access keys |
| `public` | A route that needs no permission |
| `foreign_project` | The project belongs to another account |
| `refused` | A rule of the operation itself, such as an agency's trust |
| `authentication` | The signature or token was missing or wrong |
| `host_guard` | The Host-header guard (an unknown host name, a cross-site request to the admin API), or an admin operation from another machine (`-lan`) |
| `endpoint_guard` | An outbound endpoint WeiStack will not send to, such as an SMN subscription to a refused address |
| `unchecked` | WeiStack itself: the operation did not check its permission, so it was refused with `500 WeiStack.0500`. This is a bug: please report it |
| `quota` | A quota; the detail names it |
| `data_budget` | The data limit |
| `fault` | An injected fault; the detail names the rule |
| `rate` | An [AI agent](agents.md) over its rate limit (`-agent-rate`) |
| `approval` | An approval rule: a person has to approve the call, or refused it, or it cannot be approved now; the detail is the error code |

## Where it is kept

With `-persist`, in `audit/` in the data directory, as segment files
`<first seq>.seg` of JSON lines. A segment ends at 64 MiB or at midnight
UTC. Without `-persist`, the log is in a temporary directory that is
removed when WeiStack stops, like the rest of its state.

Events are written in batches, fsynced every 200 ms or every 256 events,
so a crash can lose the events of its last moments: the batch not yet
fsynced, and events still queued. `-audit-sync` writes each event to disk
before the request finishes, at the cost of an fsync per request. The
event is written once the response is complete, so a client can have
read a large response a moment before its event is on disk; what
`-audit-sync` guarantees is that the connection does not move on to its
next request until it is. A request waits while the writer catches up: no
event is dropped while the log can be written.

If the log can no longer be written — the disk is full, or a write fails
— WeiStack fails closed rather than serving changes it cannot account
for: every mutating request (`POST`/`PUT`/`PATCH`/`DELETE`) is refused
with `503 WeiStack.0503` before it commits, and `GET /_weistack/health`
reports `503` with `status: unavailable`. Reads still serve, and the
admin API still works, so an operator can see the state, free space and
restart. The failure is sticky: recording resumes only after a restart.
At most the single request whose write first fails may have committed
unaudited; every later change is refused until recovery.

Reads through `GET /_weistack/audit` and CTS first wait for every event
already recorded to be written (not fsynced), so a client that sends its
next request on the same connection sees the previous one's event.

| Flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `-audit-sync` | `WEISTACK_AUDIT_SYNC` | off | fsync each event before its request finishes |
| `-audit-retention` | `WEISTACK_AUDIT_RETENTION` | `720h` (30 days) | How long whole segments are kept, as a Go duration: `720h`, not `30d`. At least `168h` (7 days) |
| `-audit-accept-loss` | `WEISTACK_AUDIT_ACCEPT_LOSS` | off | Start even though the log was deleted, cut or rewritten since the last run, recording `audit.lost` (see [the anchor](#the-anchor)). For one start, not to keep on |

Segments whose newest event is older than the retention are deleted at
start and every hour, oldest first, never the one being written.

The log counts toward `-max-data-bytes`, but its writes are never
refused: once the limit is reached, services refuse new resources and
uploads (507 `WeiStack.0507`) while the log goes on recording, refusals
included. A data directory close to its limit reaches it sooner than
before v0.5.

## Trace names

An API event's `op.trace_name` and `op.resource_type` are the names CTS
gives the operation (`createVpc`, `vpc`), from WeiStack's trace
catalogue:

- **Documented** names are copied from Huawei's list of operations CTS
  records, irregular spellings included (`createSecurity-group`).
- **Derived** names, marked `op.derived: true`, are WeiStack's own, for
  operations Huawei lists no trace for: the operation's verb and
  resource in lower camel case, as Huawei names its own.

`op.read_only` marks queries, which CTS shows only when its
configuration asks for read traces. Every operation of every service
is in the catalogue, and a test keeps it so. Each service's page under
[services](services/) has an "Audit" section naming its derived traces
and the fields it hides beyond the global list.

A request whose body chooses the operation (an ECS batch action, a tag
action, an EIP bind or unbind, a token by password or by token) is
traced as the operation it chose. If its body chooses none, it is
refused and has no trace name. One request gives one trace, even when
it acts on several resources: the resource ID is then left out, and
the request body lists them.

A list, or a read of a whole collection (`ListVpcs`), names no resource,
as in Huawei's CTS. A create that made nothing (denied, invalid or
failed) has no resource ID, but `op.resource_name` is the name its body
asked for (`vpc.name` for `CreateVpc`), so a reviewer sees what was
attempted. Only the name is kept: to find it, WeiStack reads the rest of
a body the service did not read, up to the 16 KiB limit below, and the
event still keeps no such body.

A request refused before its service's routes ran (a signature or
token that fails, an injected fault) still names the operation and
route it called, but no IAM actions, since none were checked. The
routes whose body or query chooses the operation (above, and OBS) name
none then.

Events v0.5.0 wrote have neither: their refused creates name no
resource, and their authentication failures no operation.

## Request and response bodies

An API event keeps the request and response bodies, stripped of secrets
(below), when all of these hold:

- the body is JSON. A response's `Content-Type` must say so
  (`application/json` or a `+json` type);
- it is at most 16 KiB. A larger body is not kept at all, rather than
  cut: a cut JSON document cannot be stripped safely;
- it is one complete JSON object or array. A request body is copied as it
  is read, so one that is not read to the end (the request was refused
  first) is not kept either.

For a request body the type does not matter, only that it is JSON. When
WeiStack read a request body that is not kept, `request` is a JSON string
that says why, such as `"(not kept: larger than 16 KiB)"`. A request that
matches no operation leaves such a string too: which of its fields are
secret is not known.

A body can name a field more than once, in any mix of upper and lower
case. Each is kept, numbered in the order sent: the second `name` is
written as `name (repeated 2)`. Usually the last value takes effect, but
objects are merged, and a `null` can leave the earlier value in place. A
field that was really sent with such a name has `(as sent)` after it.

These are never kept: query strings and headers, request or response;
the bodies of the admin API (`/_weistack/...`), which can carry state,
keys and backups; OBS bodies (objects, and OBS's XML), whatever their
type; and bodies that are not JSON, such as XML or zip archives. The
event still records the status and the number of bytes sent.

Keeping a body costs at most 16 KiB of memory for each side of a
request in flight, and never delays it: nothing is read ahead for the
log. The server itself reads a body before the service does to check its
signature, and up to 16 KiB of it with approval rules in force, since a
person approves that exact body.

## Secrets

Before a body is kept, the value of every field with one of these names
is replaced by `HIDDEN_DUE_TO_SECURITY_REASONS`, Huawei's own marker,
at any depth, in objects and arrays alike, whatever the case of the
name (`Password` is hidden as `password` is):

`password`, `original_password`, `adminPass`, `admin_pass`, `secret`,
`secret_string`, `secret_binary`, `secret_blob`, `plain_text`,
`plain_text_base64`, `private_key`, `user_data`, `token_code`,
`secret_access_key`, `security_token`, `securitytoken`, `id_token`,
`access_token`, `refresh_token`, `materials`, `random_data`.

A field holding an object or an array is replaced whole. An operation's
trace can list more fields to hide, by path: that is how a field secret
in one operation only, such as the `message` KMS signs, is hidden. The
kept
body is re-encoded compactly, with its keys sorted and its numbers as
sent.

A test sends a unique value in every one of these fields, in query
strings and in token headers to every route, and checks that none
appears in the log's files, the admin API, `weistack audit tail`, the
request log or a backup.

## The hash chain and checkpoints

Each event's `hash` is the SHA-256 of the previous event's hash followed
by the event itself (its JSON with `hash` empty); the first event chains
to 64 zeros. Every 1,000 events, within a minute of an event the last
checkpoint does not cover, at the end of each segment, at start (with
`-persist`) and when
WeiStack stops, a checkpoint records the newest sequence and hash with an
HMAC-SHA-256, keyed by a key derived from the vault key (the same key
that seals stored secrets: `vault-key.json` in the data directory, or
`-vault-key-file`).

Starting WeiStack never checks the whole chain, which would slow every
start; `weistack audit verify` does.

### The anchor

With `-persist`, WeiStack also keeps the newest checkpoint outside the
log, in its state database (`weistack.db`), signed with the same key:
the anchor. It is saved once that checkpoint is on disk, so it is never
ahead of the log. At start, the log must still hold the anchored event,
with the anchored hash. If the log was deleted, cut before that event,
or rewritten, WeiStack refuses to start (exit code 5, kind `data`) and
says what it found. Either restore the data from a backup, or start once
with `-audit-accept-loss`: the log then goes on from what is left (or
starts again), the first event recorded is `audit.lost`, naming what was
lost, and the log is anchored afresh.

A log with no anchor, written by v0.5.0, starts normally: WeiStack
records `audit.anchored` and anchors it. So does one whose state was
reset (`POST /_weistack/reset` clears the database, the anchor
included), if WeiStack stops before its next checkpoint saves the anchor
again. A backup holds the database and the log together, so a restored
data directory starts cleanly.

## Commands

```bash
weistack audit verify -data-dir ~/.local/share/weistack
weistack audit tail -n 20
weistack audit tail -follow -output json
```

On Windows PowerShell:

```powershell
weistack audit verify -data-dir "$env:LOCALAPPDATA\weistack"
weistack audit tail -n 20
weistack audit tail -follow -output json
```

**`weistack audit verify [-data-dir DIR] [-output json]`** checks every
record, the chain between them and between segments, and each
checkpoint's MAC. It reads the files without taking the log's lock, so it
works whether WeiStack is running on the directory or not; a running
WeiStack's newest record may be half-written, which verify accepts, as it
accepts a record cut short by a crash. It needs the vault key: give it
`-vault-key-file` when WeiStack is started with one. A WeiStack without
`-persist` has no log to verify once it stops. A log that starts after
event 1 must have been pruned: its newest `audit.pruned` event must name
its first event and the hash that event chains to, or verify reports it
`tampered` at that first event. A verify that runs at the instant
retention deletes segments can see their deletion before the event that
records it; run it again.

| Exit code | `kind` | When |
| --- | --- | --- |
| `0` | | Every record, link and checkpoint verifies. Prints the events, sequences, segments and checkpoints checked |
| `5` | `tampered` | A record was edited, removed or reordered, a segment is missing, or a checkpoint's MAC is wrong (or the vault key is not the one the log was written with). The message and `seq` name the first event that does not verify |
| `5` | `data` | No log in the data directory, or no vault key |

```json
{"error": {"kind": "tampered", "exit_code": 5, "message": "audit verify: ...: event 42 does not verify: the record was edited: it is not as WeiStack writes it", "hint": "...", "seq": 42}}
```

**`weistack audit tail [-n 50] [-follow] [-output json]`** prints the
newest events, oldest first: one line each (time, outcome, status, actor,
service, operation, request ID), or one JSON event per line. `-follow`
then prints new events as they are recorded, until interrupted. It reads
`audit/` in the data directory when there is a log there, running or not;
otherwise it asks the WeiStack on `-port` through the admin API, signed
with the administrator's keys, which is how to read a WeiStack without
`-persist`. Its own reads of the API are recorded like any other request,
but `-follow` does not print them.

## The admin API

`GET /_weistack/audit` returns events newest first:

```json
{"events": [{"seq": 42, "time": "2026-11-29T10:00:00Z", "kind": "api", "...": "..."}], "next_marker": "41"}
```

| Parameter | Meaning |
| --- | --- |
| `since`, `until` | RFC 3339 times, on when the request arrived; `until` is exclusive |
| `request_id`, `trace_id` | One request, or one trace |
| `principal` | A principal URN, such as `iam::<account>:user:alice` |
| `resource_id`, `operation` | A resource, or an operation such as `CreateVpc` |
| `outcome` | `allowed`, `denied`, `refused` or `not_checked` |
| `kind` | `api`, `admin` or `system` |
| `limit` | Events per page, 1 to 1000; default 100 |
| `marker` | The previous page's `next_marker`. The last page has none |

Filters match exactly. A bad parameter is `400 WeiStack.0400` with a hint.
Like every admin endpoint, it needs the administrator's credentials under
`-iam=enforce` and over `-lan`; `weistack admin GET audit` signs the call.
Reading the log is itself recorded.

## CTS

The [CTS](services/cts.md) service is a view of this log: it reads it
and never writes it. `ListTraces` shows API and system events that have
a trace name, in the caller's region and project. It never shows admin
events or WeiStack's own events such as `audit.started`.

- IAM, STS and EPS traces show in `ap-southeast-1`, or in every region
  when the CTS configuration's `is_sync_global_trace` is on.
- Read traces show only when the configuration asks for them
  (`is_support_read_only`, or the service in
  `support_read_only_services`). They are recorded either way.
- A trace's `trace_id` is a stable UUID derived from the event's
  sequence number and the vault key, so it differs between data
  directories.
- CTS queries reach the last 7 days, while the log keeps
  `-audit-retention`.

## Backups, restores and resets

`audit/` is in every backup. A backup made while WeiStack runs flushes the
log first; its manifest records `audit_last_seq`, the newest event already
on disk, and every event up to it is in the archive (events recorded while
the archive was written may follow, and the last of them may be cut short,
which the next start repairs and records as `audit.recovered`). Pruning by
`-audit-retention` waits while a backup is made.
`weistack restore` prints it (`audit_last_seq` in JSON).

After a restore, the log is the archive's, and the first start records
`audit.restored` as the next event. A reset (`POST /_weistack/reset`)
keeps the log and records `admin.reset`.

## System events

Many operations finish after their request is answered: a server is
`BUILD` for a moment before it turns `ACTIVE`, a volume extends, a
secret's scheduled deletion falls due. Each such transition records a
`system` event when it runs, as CTS records a `SystemAction` trace:

| Kind (`op.operation`) | Trace name (`op.trace_name`) | Resource type |
| --- | --- | --- |
| `ecs.server.build`, `.delete`, `.start`, `.stop`, `.reboot`, `.resize` | `buildServer`, `deleteServer`, `startServer`, `stopServer`, `rebootServer`, `resizeServer` | `ecs` |
| `ecs.volume.attach`, `.detach` | `attachVolume`, `detachVolume` | `ecs` |
| `evs.volume.create`, `.delete`, `.extend` | `createVolume`, `deleteVolume`, `extendVolume` | `evs` |
| `evs.snapshot.create`, `.rollback` | `createSnapshot`, `rollbackSnapshot` | `snapshot` |
| `ims.image.save`, `.activate` | `saveImage`, `activateImage` | `ims` |
| `vpc.vpc.create`, `vpc.subnet.create` | `createVpc`, `createSubnet` | `vpc`, `subnet` |
| `eip.publicip.create` | `createPublicip` | `eip` |
| `nat.gateway.create`, `nat.snat.create`, `nat.dnat.create` | `createGateway`, `createSnat`, `createDnat` | `natgateways`, `snatrules`, `dnatrules` |
| `rds.instance.create`, `.delete`, `.restart`, `.resize`, `.enlarge`, `.backup` | `createInstance`, `deleteInstance`, `restartInstance`, `resizeInstance`, `enlargeInstance`, `backupInstance` | `instance` |
| `kps.keypair.associate`, `.disassociate` | `associateKeypair`, `disassociateKeypair` | `keypair` |
| `csms.secret.delete` | `deleteSecret` | `secret` |
| `smn.message.deliver` | `deliverMessage` | `subscription` |

`op.service` is CTS's service type (`ECS`, `DEW` for KPS and CSMS) and
`op.resource_id` the resource the transition changed (for KPS, the task).

**Names.** Huawei documents no trace names for these transitions, so
WeiStack derives them: the kind's verb, then its resource, in lower camel
case (`ecs.server.build` is `buildServer`, `evs.volume.extend` is
`extendVolume`), with the resource type of the API trace that starts the
transition. These events have `op.derived: true`. Some derived names are
also the names of API traces (`createVpc`); the kind (`system`, CTS's
`SystemAction`) tells them apart.

**Origin.** The event has no actor: CTS shows no user for a system action.
`links.origin` is the request ID of the request that started the
transition, whose own event says who asked for it, and `links.trace_id`
is its trace: `GET /_weistack/audit?trace_id=<trace>` returns the request
and the transitions it started together.
`links.job_id` is the asynchronous job, when there is one, and
`region` and `project_id` are the resource's. A transition started by
another transition (an image's activation after its save) has the first
one's origin. Origins are kept in memory only: a transition WeiStack
resumes after a restart has no `links.origin`; its resource ID and job ID
still tie it to the request.

**Outcome and faults.** A transition that completes is rated `normal`. One
that a lifecycle fault rule failed (`POST /_weistack/faults` with `"type":
"lifecycle"`) ends the resource in its error state and is rated
`incident`, with decision `refused` by `fault` and the rule's ID as the
detail; a request fault's event carries its rule's ID the same way. A
transition that crashed is rated `incident` with the detail `the task
panicked`. A transition cancelled before it ran (its resource was deleted,
or WeiStack was reset) records nothing: the request or the `admin.reset`
that cancelled it is recorded.

## Threat model

The log is evidence for the people who run WeiStack and the agents they
let use it. What it can show:

- **Edits.** Changing any byte of a record, even whitespace, makes
  `verify` fail at that event, unless every hash after it is recomputed
  too and no checkpoint follows (see below).
- **Removals and reordering in the middle.** A missing or moved event
  breaks the chain at the first one out of place, and a missing segment
  breaks it between the segments around it.
- **Forged checkpoints.** A checkpoint's MAC needs the vault key, so a
  rewritten chain before the last checkpoint fails at that checkpoint.
- **A deleted or cut log** (with `-persist`). The next start finds the
  anchored event missing, or different, and refuses to start until the
  data is restored or the loss is accepted, which the log records.
- **Deleted oldest segments.** `verify` fails unless an `audit.pruned`
  event explains where the log starts.

Only the account WeiStack runs as can touch the files themselves:
the log's directory is `0700` and its segments `0600`. Run WeiStack as
a dedicated user, so other users of the machine can neither read nor
delete it, and keep the vault key out of the data directory
(`-vault-key-file`), so that editing the log also needs the key.

What it cannot show:

- **Someone who has the data directory and the vault key** can rewrite
  the whole chain, checkpoints included, and `verify` will pass. That is
  the machine's owner, and anyone who can act as them. Keeping the vault
  key apart from the data (`-vault-key-file`) raises the bar to having
  both.
- **Changes after the last checkpoint.** The hashes need no key, so
  whoever can write the data directory can delete the newest events, or
  append events of their own, after the last checkpoint, and the chain
  still verifies. Checkpoints come at least once a minute while events
  arrive, so this is at most the last minute or so of a running
  WeiStack.
- **Someone who changes the state database too**: deletes the log and
  the anchor's record, consistently, or deletes the whole data
  directory, which looks like a new install. Only a copy of the log kept
  on another machine survives its owner; compare `verify`'s last
  sequence with a backup's `audit_last_seq`, or with an exported copy.
- **What the client claimed.** Under `-iam=accept`, the actor is only
  what the request said; `verified: false` marks it.
- **Events lost to a crash** in its last moments, unless `-audit-sync`
  is on.
