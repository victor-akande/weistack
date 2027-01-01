# Configuration

Every setting is a flag or an environment variable. Flags take precedence
over environment variables, which take precedence over defaults.
`weistack -h` prints the full list.

```bash
weistack -persist -iam=enforce            # flags
WEISTACK_PERSIST=1 WEISTACK_IAM=enforce weistack   # the same, from the environment
```

On Windows PowerShell:

```powershell
weistack -persist -iam=enforce                     # flags
$env:WEISTACK_PERSIST = "1"                        # the same, from the environment
$env:WEISTACK_IAM = "enforce"
weistack
```

## Flags

### Listening

| Flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `-host` | `WEISTACK_HOST` | `127.0.0.1` (`0.0.0.0` in the image) | Address to bind. The default also listens on `::1`. Addresses beyond loopback are refused outside a container (the image sets `WEISTACK_IN_CONTAINER=1`): use `-lan` |
| `-port` | `WEISTACK_PORT` | `8780` | Port to listen on |
| `-lan` | `WEISTACK_LAN` | off | Serve other machines over HTTPS on `-lan-port`, always checking credentials (see [Other machines](lan.md)) |
| `-lan-port` | `WEISTACK_LAN_PORT` | `8781` | The HTTPS port `-lan` opens on every interface |
| `-lan-clients` | `WEISTACK_LAN_CLIENTS` | private and loopback ranges | Address ranges `-lan` admits, for example `192.168.1.0/24` |
| `-lan-names` | `WEISTACK_LAN_NAMES` | this machine's host name and addresses | Host names, addresses or ranges `-lan`'s CA may sign for, for example `nas,192.168.1.20`. Fixed when that CA is created: `weistack ca rotate lan` applies a change |
| `-service-ports` | `WEISTACK_SERVICE_PORTS` | none | Extra listeners that each serve one service, for example `obs=9000` |
| `-allowed-hosts` | `WEISTACK_ALLOWED_HOSTS` | none | Extra host names a loopback-bound WeiStack answers; `localhost`, IP addresses and the proxy domains always work, others are refused against DNS rebinding. `*` is one label |
| `-smn-allow` | `WEISTACK_SMN_ALLOW` | none | Comma-separated host patterns (`*` matches one label, `{region}` supported) that [SMN](services/smn.md#allowed-endpoints) HTTP/HTTPS subscriptions may deliver to in addition to loopback and private addresses; link-local and cloud metadata addresses and WeiStack's own listen ports are always refused |
| `-max-body-bytes` | `WEISTACK_MAX_BODY_BYTES` | `10485760` | Body limit for JSON APIs |
| `-shutdown-timeout` | `WEISTACK_SHUTDOWN_TIMEOUT` | `10s` | Drain time on SIGTERM |

### The cloud

| Flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `-region` | `WEISTACK_REGION` | `ap-southeast-1` | Region when a request names none |
| `-project-id` | `WEISTACK_PROJECT_ID` | generated | Default project, 32 hex characters |
| `-services` | `WEISTACK_SERVICES` | all | Comma-separated subset to enable |
| `-seed-dir` | `WEISTACK_SEED_DIR` | none | Directory of YAML files extending built-in seed data ([images](services/ims.md#adding-your-own), [flavors](services/ecs.md#adding-your-own)) |
| `-lifecycle-delay` | `WEISTACK_LIFECYCLE_DELAY` | `2s` | Duration of asynchronous transitions; `0` is instant |
| `-quotas` | `WEISTACK_QUOTAS` | a new Huawei account's | Per-project limits as `key=value,...`, `-1` unlimited, for example `vpc.vpc=500` (see [Quotas](quotas.md)) |
| `-ecs-max-servers` | `WEISTACK_ECS_MAX_SERVERS` | `20` | ECS server quota per project |
| `-ecs-max-vcpus` | `WEISTACK_ECS_MAX_VCPUS` | `80` | ECS vCPU quota per project |
| `-eip-max-per-project` | `WEISTACK_EIP_MAX_PER_PROJECT` | `50` | EIP quota per project |
| `-rds-max-instances` | `WEISTACK_RDS_MAX_INSTANCES` | `20` | RDS instance quota per project |

### Identity

| Flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `-iam` | `WEISTACK_IAM` | `accept` | `accept` takes any credentials; `enforce` requires a valid signature or IAM token, and permissions (see [Checking credentials](enforce.md)) |
| `-admin-access-key`, `-admin-secret-key` | `WEISTACK_ADMIN_ACCESS_KEY`, `WEISTACK_ADMIN_SECRET_KEY` | generated | Fix the administrator's keys, for example in CI. Prefer the environment variables for the secret: flags show in process lists |

### State

| Flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `-persist` | `WEISTACK_PERSIST` | off | Keep state on disk across restarts |
| `-data-dir` | `WEISTACK_DATA_DIR` | `~/.local/share/weistack` (`/data` in the image) | Where `-persist` keeps state and object data. macOS: `~/Library/Application Support/weistack`; Windows: `%LocalAppData%\weistack` |
| `-vault-key-file` | `WEISTACK_VAULT_KEY_FILE` | `vault-key.json` in `-data-dir` | With `-persist`, the key that seals stored secret keys, KMS key material and servers' user data, kept apart from the data. Move the existing file there; WeiStack refuses to start while a key is also left in the data directory |
| `-max-data-bytes` | `WEISTACK_MAX_DATA_BYTES` | `21474836480` (20 GiB) | Most data WeiStack keeps: records, object data and the audit log, on disk or in memory. Past it, new resources and uploads get 507 `WeiStack.0507`; changes and deletes still work, WeiStack still starts, and the audit log goes on recording. The public images, the default security group and the CTS system tracker are created on first use in a region or project, so on a full WeiStack listing them for the first time fails. `0` is no limit. Reset backups are not counted. While a backup is made, objects that are deleted or replaced still count: their space is free when the backup ends. The database file never shrinks: space that deleted records leave is used again but stays on disk, so if objects then fill the limit, the disk can hold about twice as much |
| `-audit-sync` | `WEISTACK_AUDIT_SYNC` | off | Write each [audit](audit.md) event to disk (fsync) before its request finishes, in place of batches every 200 ms |
| `-audit-retention` | `WEISTACK_AUDIT_RETENTION` | `720h` (30 days) | How long the [audit log](audit.md) keeps events, as a Go duration such as `720h` (`30d` does not parse). At least `168h` |
| `-audit-accept-loss` | `WEISTACK_AUDIT_ACCEPT_LOSS` | off | Start even though the [audit log](audit.md#the-anchor) was deleted, cut or rewritten since the last run, recording the loss in the log. For one start, not to keep on |
| `-config-snapshot-interval` | `WEISTACK_CONFIG_SNAPSHOT_INTERVAL` | `24h0m0s` | How often [Config](services/rms.md) writes a resource snapshot to a recorder's OBS bucket, as Huawei does daily; the first is written soon after the bucket is set |
| `-config-notification-interval` | `WEISTACK_CONFIG_NOTIFICATION_INTERVAL` | `6h0m0s` | How often [Config](services/rms.md) writes the changes since its last file to a recorder's OBS bucket, as Huawei does every 6 hours, when the recorder also has an SMN topic |
| `-config-interval` | `WEISTACK_CONFIG_INTERVAL` | `5m0s` | How often the [Config](services/rms.md) resource recorder sweeps for changes no request made, besides the capture that follows each change |
| `-config-retention-max` | `WEISTACK_CONFIG_RETENTION_MAX` | `0` | Most days the [Config](services/rms.md) recorder keeps history, whatever a recorder's `retention_period_in_days` asks; `0` is no cap |
| `-agent-rate` | `WEISTACK_AGENT_RATE` | `10` | Requests per second each [AI agent](agents.md) may make, all its sessions together, with a burst of twice that; over it, `429 APIGW.0308` with `Retry-After`. `0` is no limit |
| `-approvals` | `WEISTACK_APPROVALS` | `auto` | What happens to a call that an approval rule names. `auto`: it is refused until a person approves it, and then let through once; one that WeiStack cannot show exactly, with all that it acts on, is refused at once with `WeiStack.0904` (see [Approvals](enforce.md#approvals)). `deny`: it is refused at once and nothing waits, for CI. Without approval rules it changes nothing |
| `-approvals-port` | `WEISTACK_APPROVALS_PORT` | `8782` | The port of the page where a [passkey](approvals.md#approve-with-a-passkey) approves, on loopback only. `0` picks a free port. If another program has the port, no page is open |
| `-agent-trip` | `WEISTACK_AGENT_TRIP` | `20/5m0s` | Suspend an [AI agent](agents.md) after this many denials of its sessions within this time, as `COUNT/DURATION`; `0` never does |

### Proxy and TLS

| Flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `-proxy-domains` | `WEISTACK_PROXY_DOMAINS` | `myhuaweicloud.com` | Domains the proxy answers for itself |
| `-proxy-bypass` | `WEISTACK_PROXY_BYPASS` | KooCLI's downloads and API Explorer | Hosts inside the proxy domains that are passed on instead of answered: `*` is one label, `{region}` the same label everywhere. Empty turns it off |
| `-proxy-passthrough` | `WEISTACK_PROXY_PASSTHROUGH` | `loopback` | Which proxy clients may reach other hosts: `loopback`, `all` or `none` |
| `-tls-dir` | `WEISTACK_TLS_DIR` | `~/.config/weistack/tls` (`/data/tls` in the image) | Where the local CA and the administrator's keys are kept |

### Logs and metrics

| Flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `-log-level` | `WEISTACK_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `-log-format` | `WEISTACK_LOG_FORMAT` | `auto` | `json`, `text`, `pretty`, or `auto`: pretty at a terminal, JSON otherwise |
| `-output` | `WEISTACK_OUTPUT` | `text` | Output format of one-shot commands: `text` or `json` (see [Output and exit codes](#output-and-exit-codes)) |
| `-metrics` | `WEISTACK_METRICS` | off | Serve Prometheus metrics at `/_weistack/metrics` |

## Commands

| Command | What it does |
| --- | --- |
| `weistack` | Start the emulator |
| `weistack version` | Print the version |
| `weistack healthcheck` | Exit 0 if a running emulator is healthy, for container health checks |
| `weistack credentials [-create]` | Print the administrator's keys as `export` lines for the SDKs and Terraform: `eval "$(weistack credentials)"`. Refuses with exit `5` when no keys exist; `-create` makes keys before first start |
| `weistack ca [-lan]` | Print the proxy CA's certificate, or with `-lan` the certificate other machines trust for `-lan`, and where it is kept |
| `weistack ca rotate [proxy\|lan]` | Replace both CAs, or one, with new ones; restart WeiStack and trust the new certificates in place of the old |
| `weistack admin METHOD PATH [BODY]` | Call the admin API, signed with the administrator's keys, for example `weistack admin GET services` |
| `weistack obs adopt BUCKET...\|-all [-dry-run]` | Give the primary account the OBS buckets made without a known access key, which nobody reaches under `-iam=enforce` (see [Checking credentials](enforce.md#buckets-made-without-a-key)); `-dry-run` lists every such bucket, and why one cannot be adopted, in both modes |
| `weistack backup [FILE]` | Archive the data directory, whether WeiStack is running on it or not; `-` writes to stdout, and `-allow-missing` goes on where data of stored objects is missing |
| `weistack restore FILE` | Unpack an archive into an empty data directory |
| `weistack audit verify` | Check the [audit log](audit.md)'s every record, chain and checkpoint; exit `5` with the first bad sequence when it was tampered with |
| `weistack audit tail [-n 50] [-follow]` | Print the newest audit events, and with `-follow` the ones after |
| `weistack agent create NAME -policy readonly\|operator [-ttl 1h]` | Give an AI agent an identity of its own, with only the rights it needs, and write its agent file (see [AI agents](agents.md)); `-policy-file FILE` gives it an IAM 5.0 policy instead |
| `weistack agent list` | List the agents: policy, state and when each was made |
| `weistack agent suspend NAME [-reason TEXT]`, `weistack agent resume NAME` | Refuse every session of an agent at once, and start no new one, until it is resumed |
| `weistack mcp NAME [-agent-file FILE] [-use-lan]` | Serve the Model Context Protocol on stdin and stdout as the agent `NAME`, for an MCP client such as Claude Code or Cursor (see [AI agents](agents.md#connect-an-mcp-client)); refuses to start against `-iam=accept` |
| `weistack agent revoke NAME [-now]` | Delete an agent's user and bootstrap key, and its agent file; its sessions run until they expire, or with `-now` end at once |

Commands that talk to a running emulator or its data take the same flags
it was started with, such as `-data-dir` or `-port`. The flags may come
before or after a command's arguments: `weistack backup -data-dir DIR FILE`
and `weistack backup FILE -data-dir DIR` are the same. After `--`,
everything is an argument.

## Output and exit codes

Every one-shot command (`version`, `healthcheck`, `ca`, `credentials`,
`admin`, `backup`, `restore` and `audit`) accepts `-output text|json` (or
`WEISTACK_OUTPUT`). `version` accepts only `-output` and `-h`. The
server itself accepts `-output` and ignores it; its logs use
`-log-format`.

In `json` mode, stdout carries one JSON document followed by a newline:
an object for each command except `admin`, which passes the response
body through unchanged, and `audit tail`, which prints one event per line. The status notes that commands print to stderr
in `text` mode (such as where credentials came from or what `backup`
wrote) are omitted, since their fields are in the JSON. Log lines may
still go to stderr, and so do the notes of `restore`: about agents that
work again, approval rules that the backup does not hold, stored data
that it lacks, and partial copies that a stopped restore left.

### Exit codes

Exit codes apply in both `text` and `json` modes. When the server itself
fails to start, the same codes apply: `2` for a configuration error, `5`
for a data directory problem, and `1` for anything else.

| Code | `kind` in JSON | When |
| --- | --- | --- |
| `0` | — | Success, and `-h` |
| `1` | `internal` | Anything not below |
| `2` | `usage` | A bad flag or flag value, a missing or extra argument, or an unknown `-output` value |
| `3` | `unreachable` | No WeiStack answered: the HTTP request failed before any response, such as a refused connection, a timeout or a DNS failure |
| `4` | `api` | WeiStack answered with a status outside 2xx (`admin`, `agent`, `obs`, `healthcheck`, and `backup` when it asks a running server) |
| `5` | `data` | The data directory, the TLS directory, the credentials or a backup archive is the problem: missing, not WeiStack's, in use, not empty (`restore`), written by a newer release, unsafe permissions, or a damaged archive |
| `5` | `tampered` | `audit verify` found a record, link or checkpoint that does not verify; the JSON error adds `"seq"`, the first event that does not |

### JSON stdout

| Command | stdout in `json` mode |
| --- | --- |
| `version` | `{"version": "0.6.0", "commit": "...", "built": "..."}` |
| `healthcheck` | The body `/_weistack/health` returned, unchanged |
| `ca` | `{"path": "<dir>/ca.pem", "certificate_pem": "-----BEGIN..."}` |
| `credentials` | `{"source": "<from>", "created": false, "access_key": "...", "secret_key": "...", "env": {"HUAWEICLOUD_SDK_AK": "...", "HUAWEICLOUD_SDK_SK": "...", "HW_ACCESS_KEY": "...", "HW_SECRET_KEY": "..."}}` (`"created": true` when `-create` created new keys, `"created": false` otherwise; `env` has those four keys) |
| `admin` | The response body, unchanged, on 2xx. Every admin endpoint answers JSON except `metrics`, `ca` and `backup`, whose bytes pass through unchanged in both modes |
| `obs adopt` | `{"dry_run": false, "account_id": "...", "buckets": [{"name": "my-bucket", "status": "adopted", "reason": "...", "owner": "anonymous", "region": "...", "created": "...", "adopted_by": "...", "adopted_at": "..."}]}` (`adopted_by` and `adopted_at` only for an adopted bucket; a dry run's `status` is one of those in [Checking credentials](enforce.md#buckets-made-without-a-key)) |
| `backup` | `{"file": "<path>", "data_dir": "<dir>", "from": "server"}` when a running WeiStack made it, or `"from": "directory"` when read from the directory; with `-allow-missing`, also `missing_count` and `missing` if the backup lacks data |
| `restore` | `{"data_dir": "<dir>", "made_by": "<version>", "made_at": "<RFC 3339 UTC>", "vault_key": true, "audit_last_seq": 42}` (`vault_key` is `false` when the archive holds no vault key; `audit_last_seq` is the newest audit event the archive holds, `0` for archives made before v0.5) |
| `audit verify` | `{"intact": true, "dir": "<dir>/audit", "events": 42, "first_seq": 1, "last_seq": 42, "segments": 1, "checkpoints": 2, "truncated": false}` |
| `audit tail` | One audit event per line, oldest first (see [Audit log](audit.md)) |

### Errors

In `text` mode, errors go to stderr as `weistack: <message>`. In `json`
mode, stderr receives one JSON document:

```json
{"error": {"kind": "api", "exit_code": 4, "message": "admin: GET /_weistack/nothing returned 404 Not Found", "status": 404, "response": {"error_code": "WeiStack.0404", "error_msg": "..."}}}
```

- `kind`, `exit_code` and `message` are always present. `message` has no
  `weistack: ` prefix.
- `seq` appears only for `tampered` errors.
- `status` and `response` appear only for `api` errors. `response` is
  the body as JSON when it is valid JSON, and a JSON string otherwise.
- When the response carried an `X-WeiStack-Hint` header,
  `"hint": "<header>"` is added to `error`; in `text` mode,
  `hint: <header>` is printed on a second line.

## How requests are routed

One listener (default port `8780`) serves every service. A request is
matched, in order, by:

1. **Host header**, in Huawei's endpoint form
   `{service}.{region}.myhuaweicloud.com` (also `{bucket}.obs.{region}...`
   and, for convenience, `{service}.localhost`). The region in the host name
   scopes the request.
2. **Path prefix** `/{service}/...`, for clients that only accept a base
   URL. The prefix is stripped, so the service sees the real API path.

Anything else gets the API gateway's own `APIGW.0101` 404. An operation
that a service does not emulate yet returns `501` with code `WeiStack.0501`
and a message naming the operation, so a gap is never mistaken for a bug.

Clients that let you override endpoints can address WeiStack directly
instead of through the proxy:

| Client can set | Use | Example |
| --- | --- | --- |
| A full endpoint per service | Path prefix, or a host name that resolves to WeiStack | `http://127.0.0.1:8780/vpc` |
| Only a base URL, path kept | Path prefix | `http://localhost:8780/vpc` |
| A different port per service | `-service-ports` | `-service-ports obs=9000` |

`{service}.localhost` host names also route, but whether they resolve to
the loopback depends on the system resolver (it does not in WSL, for
example), so prefer the proxy. The official Go SDK discards any path in
its endpoint, so use the proxy or a dial override with it. See
[Connecting clients](clients.md) for each client.

## What every response carries

Response bodies are exactly as Huawei Cloud sends them. WeiStack adds
only headers:

| Header | When | What it holds |
| --- | --- | --- |
| `X-Request-Id` | Always | The request's ID. It also appears in WeiStack's log. |
| `traceresponse` | Always | W3C Trace Context: `00-<trace-id>-<span-id>-<flags>`. Send a `traceparent` header and the request joins your trace. Without one, WeiStack starts a new trace. WeiStack's log records both IDs as `trace_id` and `span_id`, which links your own traces, an agent's for example, to what WeiStack did. |
| `X-WeiStack-Hint` | On some errors, and on a v3 security group rule sent with port fields the API does not define | What to do about it, in one line. Examples: which setting refused a request, which fault rule injected an error, how to sign a request. A permission denial's hint says where to decode the explanation, not what it says. |

Every header can be read by pages in a browser (CORS).

## Admin API

| Endpoint | Purpose |
| --- | --- |
| `GET /_weistack/health` | Liveness and version. `503` with `status: unavailable` when the [audit log](audit.md) cannot be written, since WeiStack then refuses changes. While approval rules are in force, or may be and cannot be read, a caller on the same machine also gets `approvals`: the `mode`, whether calls can be approved now (`ready`), the number of `rules`, and what [`weistack doctor`](isolation.md#isolated) needs: `effective_rules` (those that can hold a call), `coverage`, `approver_uids`, `unknown_approvers`, and a `page_nonce` that the approval page answers with too |
| `GET /_weistack/services` | Enabled services, default region, project ID and account |
| `GET /_weistack/inventory` | Every resource, with its tags and relationships, in the shape of Huawei Cloud's Config (see [Inventory](inventory.md)) |
| `GET /_weistack/state` | Dump of every stored resource as JSON |
| `POST /_weistack/reset` | Wipe all state, pending transitions and injected faults; with `-persist`, after keeping a backup in `backups/` in the data directory; `missing_count` and `missing` in the answer say what it lacks |
| `GET /_weistack/backup` | A backup of the persisted data, as `.tar.gz` (only with `-persist`; `weistack backup` fetches it, and `weistack restore` restores it; `?allow_missing=true` is `-allow-missing`, and `409` means that another backup is being made) |
| `GET /_weistack/ca` | The proxy's CA certificate, as PEM |
| `GET /_weistack/lan-ca` | With `-lan`, the certificate of the CA that `-lan`'s listener presents, as PEM |
| `GET /_weistack/operations` | The catalogue of operations: service, name, method, path, IAM actions, trace name, read-only |
| `POST /_weistack/permissions` | What the caller's own policies say of some IAM actions, `{"actions": ["vpc:vpcs:create"], "project_id": "..."}`: `allowed`, `denied`, `depends` (on the resource or the request's conditions) or `unknown`. WeiStack's own; Huawei has no such API |
| `GET /_weistack/accounts` | Every account: the primary one and those added |
| `POST /_weistack/accounts` | Add an account, `{"name": "partner"}`; returns its root user's keys |
| `GET /_weistack/audit` | The [audit log](audit.md)'s events, newest first, filtered by `since`, `until`, `request_id`, `trace_id`, `principal`, `resource_id`, `operation`, `outcome` and `kind`, paged with `limit` and `marker` |
| `POST /_weistack/obs/adopt` | Adopt buckets made without a known access key, `{"buckets": ["my-bucket"]}` or `{"all": true}`; with `"dry_run": true`, only say where each bucket stands. Adopting works only under `-iam=enforce`, and only with the administrator's own key (see [Checking credentials](enforce.md#buckets-made-without-a-key)) |
| `POST /_weistack/config/capture` | Run one Config capture now, for every account with a resource recorder, and return when it is written, so a test reads history without waiting (see [Config](services/rms.md)) |
| `GET /_weistack/config/history` | An account's recorded Config history as WeiStack stores it, oldest first, with what Huawei's history API does not show: `commit_seq`, `generation_id`, `source` and the `request_id` of the request that made the change. Filtered by `account_id` (default: the primary account) and `resource_id`, paged with `after` (a `commit_seq`) and `limit` (1 to 1000) |
| `GET /_weistack/metrics` | Prometheus metrics (only with `-metrics`) |
| `GET /_weistack/approvals` | The calls that wait for a person's approval, and those decided lately, with the number of rules in force and whether calls can be approved now |
| `GET /_weistack/approvals/{id}` | The state of one approval, for whoever made the call: `pending`, `approved`, `denied`, `expired`, `invalidated` or `used` |
| `GET /_weistack/approvals/{id}/details` | One approval in full: the request as it was received, who sent it, and the resources it acts on |
| `POST /_weistack/approvals/{id}/approve`, `.../deny` | Decide, `{"shown": "..."}` with the SHA-256, in hex, of the body of `details` exactly as you received it. The answer counts only for what was shown: if WeiStack has anything else under that ID, it answers `409` and decides nothing. An approval lets the same request through once |
| `GET`, `POST`, `DELETE /_weistack/faults` | List, add and clear injected faults; `DELETE /_weistack/faults/{id}` removes one (see [Injecting faults](faults.md)) |

Under `-iam=enforce`, and always over `-lan`, every endpoint but `health`,
`ca`, `operations`, `permissions` and `approvals/{id}` needs the
administrator's credentials. `permissions` needs any valid signature,
and answers about the signer only. `approvals/{id}` answers only the
identity that made the call. The other approvals endpoints take only the
administrator's own access key, not a token or temporary credentials,
and only from the same machine; with `-iam=accept` they answer nobody.
`weistack admin` signs the call with them, for example `weistack admin
POST reset` (see [Checking credentials](enforce.md)). With `-iam=accept`
the admin API is open to anyone who can reach the port: keep it to
yourself.

## Accounts and the administrator

WeiStack has a primary account (Huawei Cloud's "domain") and an
administrator. More accounts can be added through the admin API, to try
what one account may do in another (see
[IAM: accounts](services/iam.md#accounts)).

The administrator's keys are generated when WeiStack starts for the first
time and kept beside the CA (`admin-credentials.json` in `-tls-dir`,
readable only by you), so they stay the same across restarts. The banner
shows them, and `weistack credentials` prints them. Give it the `-tls-dir`
the emulator was started with: if that directory holds no keys yet (and
`-admin-access-key` is not set), `weistack credentials` refuses, writes
nothing to stdout, exits `5`, and reports the directory it looked in with
a hint to pass `-tls-dir` or `-create`. Pass `-create` to make keys for a
WeiStack not started yet: it writes `admin-credentials.json`, warns on
stderr in text mode, and reports `"created": true` in `-output json` mode.
When keys already exist, `-create` leaves them untouched (`"created": false`,
no warning).

`/_weistack/services` reports the account's ID and name. Keys WeiStack
knows, the administrator's and IAM users' (see
[IAM: access keys](services/iam.md#access-keys)), act for the account:
their OBS buckets belong to it, as on Huawei Cloud. So do temporary
credentials, with their security token (see
[IAM: temporary credentials](services/iam.md#temporary-credentials)):
another account that assumes one of the account's agencies acts in it.

With `-iam=accept`, signatures and tokens are parsed but not checked: any
access key and secret key work, and a key WeiStack does not know is an
owner of its own. With `-iam=enforce`, they are checked as Huawei Cloud
checks them; see [Checking credentials](enforce.md).
