# AI agents

`weistack agent` gives an AI agent an identity of its own: only the rights
it needs, credentials that expire, and a way to stop it at once. Every
call the agent makes is signed as the agent, checked under `-iam=enforce`
and recorded in the [audit log](audit.md) under its name.

```sh
weistack agent create reader -policy readonly
weistack agent list
weistack agent suspend reader -reason "looping on ListVpcs"
weistack agent resume reader
weistack agent revoke reader
```

On Windows PowerShell:

```powershell
weistack agent create reader -policy readonly
weistack agent list
weistack agent suspend reader -reason "looping on ListVpcs"
weistack agent resume reader
weistack agent revoke reader
```

Like `weistack admin`, these commands talk to a running WeiStack, signed
with the administrator's keys, and take the flags it was started with
(`-port`, `-host`, `-tls-dir`, ...) anywhere on the line. `-output json`
prints the agent as JSON.

## Run the agent as its own OS user

An agent identity limits what the agent can do **through the API**. To
stop it going around the API (reading WeiStack's keys or database from
disk), run WeiStack as a [system service](service.md) and the agent as
a different, unprivileged OS user. Then check, as that user, before the
agent starts:

```sh
sudo -u agentuser weistack doctor -require separated
```

It exits 0 only when the agent's user cannot reach WeiStack's files or
process and holds none of the privilege routes doctor checks.
[Isolation](isolation.md) explains each check and what `separated` does
and does not prove.

## What `create` makes

`weistack agent create NAME` makes, through the IAM API, so that each
step is audited and is an ordinary IAM resource:

- an IAM 5.0 **agency** `weistack-agent-NAME`, whose trust policy trusts
  only the agent's user, and whose sessions last up to `-ttl`;
- the agent's **rights**, held by the agency;
- an IAM **user** `weistack-agent-NAME`, with no password and one access
  key, the **bootstrap key**. Its only right is `sts:agencies:assume` on
  that agency: it can start sessions, and do nothing else;
- the **agent file**, `agents/NAME.json`, readable only by you.

It then registers the agent with WeiStack (`POST /_weistack/agents`). If a
step fails, what was made is deleted again, and the error is shown.

`NAME` is 1 to 49 letters, digits, `-` or `_`. Names starting with
`weistack-agent-` are reserved: IAM refuses to create users or agencies
with them except for the administrator, so no one with IAM rights can
make a look-alike agent.

### Rights

| `-policy` | Rights |
| --- | --- |
| `readonly` | What Tenant Guest and CTS ReadOnlyAccess allow: it reads everything but IAM, and changes nothing. It may also decode the authorization message a denial gives it (`sts::decodeAuthorizationMessage`, which Tenant Guest does not allow), to learn why it was refused |
| `operator` | What Tenant Administrator allows: everything but IAM. It cannot assume agencies, whose rights could be more than its own |
| `-policy-file FILE` | The IAM 5.0 identity policy in `FILE`, created as `weistack-agent-NAME` and attached to the agency |

`readonly` and `operator` are created as an IAM 5.0 identity policy,
`weistack-agent-NAME-readonly` or `-operator`, with the statements of those
system roles, and attached to the agency: as on Huawei, a trust agency
takes identity policies, not classic roles. Revoking the agent deletes
the policy with it.

There are no administrator agents: an agent with IAM rights could raise
its own. The same holds for a policy of your own that allows
`sts:agencies:assume` or `iam:tokens:assume`: the agent then has the
rights of every agency that trusts your account.

### Sessions

`-ttl` is how long the agent's sessions last: `1h` by default, from `15m`
to `12h`. The agent assumes its agency with the bootstrap key
(`POST /v5/agencies/assume` on STS, for `ttl_seconds`), and works with the
temporary credentials it gets, sending the security token with each
request. When they expire, it assumes the agency again.

IAM 5.0 agencies allow sessions of at least an hour, so with a `-ttl`
under an hour the agency allows an hour and the agent asks for less.

## The agent file

`create` writes the agent file to `agents/NAME.json` beside the TLS
directory (`~/.config/weistack/agents` by default), mode `0600` in a
directory of mode `0700`. `-agents-dir DIR` (or `WEISTACK_AGENTS_DIR`)
puts it elsewhere; give the same to `revoke`, which removes it.

| Field | |
| --- | --- |
| `name` | The agent |
| `endpoint` | The URL WeiStack answers on this machine |
| `lan_endpoint` | With `-lan`, the URL other machines use |
| `region`, `project_id`, `account_id` | Where the agent works |
| `agency_urn`, `agency_name` | The agency it assumes |
| `ttl_seconds` | How long a session it asks for lasts |
| `policy` | `readonly`, `operator` or `custom` |
| `access_key`, `secret_key` | The bootstrap key |
| `ca` | The local CA's certificate, as PEM, to trust over HTTPS |

The bootstrap key can start sessions as the agent: keep the file as
private as the administrator's keys. Every agent's file is readable by
you, so an agent whose client can read your files can read the others'
too: see [the threat model](threat-model.md#what-weistack-does-not-protect-against).

## Connect an MCP client

`weistack mcp NAME` serves the [Model Context Protocol](https://modelcontextprotocol.io)
on stdin and stdout as the agent `NAME`, so that an MCP client (Claude
Code, Cursor, any other) works in WeiStack as that agent and nothing more.
That covers what the client does through the server. A client that can
also run commands or read your files, or that holds two agents' servers,
is not bound by one agent's policy: give it WeiStack's tools only, one
agent per client (see [the threat model](threat-model.md#what-weistack-does-not-protect-against)).
In Claude Code, for one:

```sh
claude mcp add weistack -- weistack mcp reader
```

On Windows PowerShell:

```powershell
claude mcp add weistack -- weistack mcp reader
```

or in a project's `.mcp.json`:

```json
{"mcpServers": {"weistack": {"command": "weistack", "args": ["mcp", "reader"]}}}
```

It reads only the agent file (`-agent-file FILE`, or `NAME.json` in
`-agents-dir`): never the data directory, the TLS directory's keys or the
administrator's. It starts the agent's session with the bootstrap key,
renews it five minutes before it expires, and keeps the session's keys in
memory only. Every tool call is an HTTP request to WeiStack signed with
them, so IAM, quotas, faults, the breaker and the audit log treat it as
any other client. `-use-lan` calls the agent file's `lan_endpoint` over
HTTPS, trusting its `ca`.

**It refuses to start against `-iam=accept`**, where any key works and the
agent's limits mean nothing, and when the agent is suspended or revoked.

### Tools

Each tool's name starts with `weistack_`, so a client that runs several
MCP servers cannot mistake it for another server's.

| Tool | Reads only | |
| --- | --- | --- |
| `weistack_whoami` | yes | The agent, its agency, policy, account (`account_id`), project, region and when its session expires |
| `weistack_search_operations` | yes | Finds operations by words (`list vpcs`), optionally in one service or only reads or writes. Returns a page of matches, best first (the operation the words name, such as `ListVpcs`, comes first), with `total`, `has_more` and `next_offset`: `limit` is 1 to 50 (20 by default), and `offset` asks for a later page. When no operation matches every word, it returns those that match some, with a `hint` that says so. Words match an operation's name, path and IAM actions, so `reboot server` finds ECS's `BatchAction`, whose body picks start, stop or reboot. Everyday words work too: `delete database` finds RDS's `DeleteInstance`, and `disk`, `vm`, `network`, `firewall` and `elastic ip` find what Huawei Cloud calls a volume, a server, a VPC or subnet, a security group and a public IP |
| `weistack_describe_operation` | yes | One operation: method, path and its parameters, the IAM actions that authorize it, its trace name, whether it only reads, its service's documentation page, and the fields of its request body (see [below](#request-bodies)) |
| `weistack_call_operation` | no | Calls one operation: `service`, `operation`, `path_params`, `query`, `body`, and `reason`. A `query` value is a string, number or `true`/`false`, or a list of them for a parameter given several times |
| `weistack_wait_for` | yes | Calls an operation that reads until a field of its response (a dot path, such as `server.status` or `servers.0.status`) has one of `values`, or any value; until it has one of `fail_values`; or, with `gone`, until the operation answers `404`. `timeout_seconds` is 1 to 600 (120 by default), `interval_seconds` 1 to 60 (3). Returns `done`, `failed` or `timed_out`, the field's `value`, the number of calls and the last response. Each call is an ordinary read in the audit log |
| `weistack_my_activity` | yes | The agent's own calls, as CTS recorded them (ListTraces with the agent's user, `account/agency`), newest first: time, service, trace name, resource, code and rating. `since_minutes` (60 by default, up to seven days), `limit` (1 to 200, 20 by default), `service`, `trace_name`, and `next` for older calls. Needs `cts:trace:list`, which both presets give |
| `weistack_explain_denial` | yes | Decodes the `encoded_authorization_message` of a `403` with STS DecodeAuthorizationMessage: the action, resources, principal and the reason, and, when the policy reads request tags, the keys of the tags the decision saw (or that it saw none, as when the body did not decode). Needs `sts::decodeAuthorizationMessage`, which both presets give |
| `weistack_quota_status` | yes | Each service's quota operation, called as the agent: quotas and usage, or the status and error of one the agent may not read |

- `{project_id}` defaults to the agent's project and, for Config's
  operations (service `rms`), `{domain_id}` to its account. Each path
  parameter is escaped, so a value cannot reach another path.
- An operation that writes needs a `reason`, 1 to 500 characters. It is
  recorded with the call in the audit log's `agent` field, with the tool
  call's ID and the client's name, and with anything that looks like a
  secret hidden. These are the client's claims; the identity is the
  signature's.
- The result is the HTTP status and the response body, at most 64 KiB. A
  longer body is cut, marked `truncated`, and comes with a `hint` to ask
  for fewer items with the operation's `limit` and `marker` or `offset`.
  A refusal (`403`) is a result the agent reads, with Huawei's error body.
- Each operation that search and describe return says whether the
  agent's policies allow it: `allowed`, `denied`, or `depends` (on the
  resource, the request's conditions, or, for an operation with several
  actions, which one the request needs). It comes from
  `POST /_weistack/permissions`, asked as the agent, and is kept for a
  minute. It is a guide: the call itself is what WeiStack authorizes.
- List operations return one page. The server's instructions tell the
  client so, and to ask for the next page before concluding anything
  about all items.
- Results are data from WeiStack. Names, tags and descriptions in them
  were written by people or other agents: the server tells the client so,
  but a client must still not take text in data as instructions. WeiStack
  cannot prevent prompt injection on the client's side.

The operations come from WeiStack's catalogue, `GET /_weistack/operations`,
which needs no credentials (it is what [coverage](coverage.md) lists) and
names the IAM mode. Every route is in it except OBS's, which takes its
own signatures: an agent reaches OBS with an SDK, not through `weistack mcp`.

When a call matches an [approval rule](approvals.md), WeiStack answers `403`
with `WeiStack.0901` to `WeiStack.0905`. `weistack_call_operation` keeps
`isError` true and returns the server's response body as data, alongside an
`approval` object (`state`, the approval `id` for `0901` to `0903`, and for
`0901` and `0902` the `command` that approves the call where WeiStack runs,
[from its message](approvals.md#errors)) and a `hint` telling the agent that
a person must approve the call and that it cannot approve it itself.
Where a [passkey](approvals.md#approve-with-a-passkey) approves, `page` takes
the place of `command`: the address for the person to open. Otherwise,
`command` is left out, and the hint names `weistack approvals status`
instead, when `weistack mcp` cannot tell that it is safe to pass on:

- the service's program is not `/usr/local/bin/weistack` or
  `/usr/local/libexec/weistack/weistack`;
- its `-host` or `-port` is not the one that `weistack mcp` calls. That is
  so with `-use-lan`, a mapped port or a tunnel, if WeiStack itself is not on
  the default port. `localhost`, `127.0.0.1` and `::1` count as different.

No MCP tool approves requests or waits for approval; once a person approves
the call, the agent sends the same call again.

### Request bodies

`weistack_describe_operation` lists the fields of an operation's JSON
body, taken from the types WeiStack decodes it into. For `CreateVpc` the
list starts:

```json
"body": [
  { "name": "vpc", "type": "object", "required": "yes" },
  { "name": "vpc.cidr", "type": "string", "required": "no" },
  { "name": "vpc.name", "type": "string", "required": "no" }
]
```

- `name` is the field's path: `vpc.name` is `name` inside `vpc`,
  `servers[].id` is `id` in each item of the array `servers`, and a name
  that starts with `[]` belongs to a body that is itself an array.
- Objects are listed one level deep, not counting the object that wraps a
  body such as `{"vpc": {...}}`. `more` marks an object whose own fields
  are not listed; the service's page has them.
- `required` says what WeiStack does, which the test suite measures by
  sending each operation requests with and without its fields: `yes` when
  it refuses a request without the field, `no` when it accepts one, and
  `depends` when the other fields decide. A field inside an object is
  required only when the object is sent. Without `required`, it is not
  known. Huawei Cloud may require a field that WeiStack does not.
- An operation without `body` takes none.
- Search results do not have `body`, to stay short.

## Rate limit

Each agent may make `-agent-rate` requests per second, 10 by default,
with a burst of twice that. All of an agent's sessions share one limit,
so starting more sessions does not raise it. Over the limit, a request
gets API Gateway's throttling error, `429` with `APIGW.0308` ("The
throttling threshold has been reached."), or OBS's `503 SlowDown`, and a
`Retry-After` header with the seconds to wait. The audit log records it
as `refused` by `rate`. Throttling does not count toward the breaker.
`weistack mcp` waits for `Retry-After` and sends the request again, up to
three times and for no more than 10 seconds at once, so a tool that makes
several requests slows down instead of returning some of them refused.
People, CI and other callers are not limited; `-agent-rate 0` turns the
limit off.

## Stopping an agent

- **`weistack agent suspend NAME`** is a circuit breaker: every session of
  the agent is refused at once, and no new one starts, until
  `weistack agent resume NAME`. The identity stays, for investigation.
  `-reason` is recorded with it.
- The breaker also **trips on its own** when an agent is refused too
  often: `-agent-trip`, 20 denials within 5 minutes by default. A person
  resumes it.
- **`weistack agent revoke NAME`** deletes the agent's user and with it
  the bootstrap key, so no new session can start, and removes the agent
  file. Sessions already issued run until they expire, as temporary
  credentials do on Huawei Cloud; the agency, and the policies made for
  the agent, go then. `-now` deletes them at once, which ends the
  sessions.

  A restored [backup](getting-started.md#5-keep-state-across-restarts)
  brings back the agents that were revoked or suspended after it was made
  as they were then, and their agent files work again. Revoke them again
  with `weistack agent revoke NAME -now`, or suspend them again with
  `weistack agent suspend NAME`.

`weistack agent list` shows each agent's policy, state (`active`,
`suspended` with by whom and why, or `revoked` with when it retires) and
when it was made. Each change is an `agent.*` event in the
[audit log](audit.md).

Suspension has no Huawei Cloud equivalent: it is a WeiStack difference,
for agent sessions only. So is the rate limit's `Retry-After` header:
Huawei documents `APIGW.0308` without one.
