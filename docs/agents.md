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

Like `weistack admin`, these commands talk to a running WeiStack, signed
with the administrator's keys, and take the flags it was started with
(`-port`, `-host`, `-tls-dir`, ...) anywhere on the line. `-output json`
prints the agent as JSON.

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
| `readonly` | What Tenant Guest and CTS ReadOnlyAccess allow: it reads everything but IAM, and changes nothing |
| `operator` | What Tenant Administrator allows: everything but IAM |
| `-policy-file FILE` | The IAM 5.0 identity policy in `FILE`, created as `weistack-agent-NAME` and attached to the agency |

`readonly` and `operator` are created as an IAM 5.0 identity policy,
`weistack-agent-NAME-readonly` or `-operator`, with the statements of those
system roles, and attached to the agency: as on Huawei, a trust agency
takes identity policies, not classic roles. Revoking the agent deletes
the policy with it.

There are no administrator agents: an agent with IAM rights could raise
its own.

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
| `access_key`, `secret_key` | The bootstrap key |
| `ca` | The local CA's certificate, as PEM, to trust over HTTPS |

The bootstrap key can start sessions as the agent: keep the file as
private as the administrator's keys.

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

`weistack agent list` shows each agent's policy, state (`active`,
`suspended` with by whom and why, or `revoked` with when it retires) and
when it was made. Each change is an `agent.*` event in the
[audit log](audit.md).

Suspension has no Huawei Cloud equivalent: it is a WeiStack difference,
for agent sessions only.
