# WeiStack

[![CI](https://github.com/victor-akande/weistack/actions/workflows/ci.yml/badge.svg)](https://github.com/victor-akande/weistack/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/victor-akande/weistack)](https://github.com/victor-akande/weistack/releases)
[![Docker image](https://img.shields.io/docker/image-size/victhedev/weistack/latest?label=image)](https://hub.docker.com/r/victhedev/weistack)
[![Licence](https://img.shields.io/github/license/victor-akande/weistack)](LICENSE)

**Huawei Cloud on your own machine.** WeiStack is a local emulator of core
Huawei Cloud services, for development, tests and CI. Huawei's own
Terraform provider, SDKs and KooCLI work against it unchanged: they keep
the real endpoints and reach WeiStack as an HTTPS proxy, so nothing you run
can reach the real cloud by mistake, and nothing costs money. AI
assistants can use it too, in plain language, [over MCP](#use-it-from-an-ai-assistant-mcp).

```bash
weistack                                 # start it
export HTTPS_PROXY=http://127.0.0.1:8780 # send Huawei Cloud's endpoints to it
terraform apply                          # your real configuration, unchanged
```

On Windows PowerShell:

```powershell
weistack                                   # start it
$env:HTTPS_PROXY = "http://127.0.0.1:8780" # send Huawei Cloud's endpoints to it
terraform apply                            # your real configuration, unchanged
```

WeiStack is an independent project. It is not affiliated with, endorsed
by, or sponsored by Huawei.

## Contents

- [What's new in v0.8.0](#whats-new-in-v080)
- [Why WeiStack](#why-weistack)
- [Use it from an AI assistant (MCP)](#use-it-from-an-ai-assistant-mcp)
- [What it emulates](#what-it-emulates)
- [Quick start](#quick-start)
- [Connecting your tools](#connecting-your-tools)
- [Ways to run it](#ways-to-run-it)
- [Examples](#examples)
- [Documentation](#documentation)
- [Upgrades and your data](#upgrades-and-your-data)
- [Security](#security)
- [Contributing](#contributing)

## What's new in v0.8.0

- **Approval rules.** An agent works by itself, and a call you named, such as
  a delete, waits until you have read it and typed `yes`.
  [Approvals](docs/approvals.md)
- **Two new examples.** [Approve before delete](examples/approve-before-delete/README.md),
  with a real AI agent, and
  [The night Johannesburg went dark](examples/region-failover/README.md), a
  failover between two regions.

[All releases](https://github.com/victor-akande/weistack/releases)

## Why WeiStack

- **Your real tools, unchanged.** Terraform's `huaweicloud` provider, the
  Go and Python SDKs, the OBS SDKs, KooCLI and S3 tools speak to WeiStack
  exactly as they speak to Huawei Cloud. You test the code you ship.
- **It behaves like the cloud.** Resources move through the same states
  (`CREATING`, then `ACTIVE`), quotas start at a new Huawei account's
  defaults, and errors carry Huawei's documented codes and shapes. An
  operation WeiStack does not emulate answers `501 WeiStack.0501` and names
  itself, so a gap is never mistaken for a bug in your code.
- **Real identity, when you want it.** By default any credentials work.
  With `-iam=enforce`, every request must be signed with known keys and is
  allowed only what the caller's IAM permissions allow, with the denials
  Huawei returns. Users, groups, roles, policies, agencies, temporary
  credentials and KMS keys are all real.
- **Small and fast.** One static binary with no dependencies, for Linux,
  macOS and Windows on amd64 and arm64, and a multi-architecture Docker
  image of about 5 MB. CI checks on every change that it starts in under a
  second and idles in under 50 MB of memory.
- **Ready for AI agents.** `weistack mcp` is a
  [Model Context Protocol](https://modelcontextprotocol.io) server, so your
  AI assistant can work in WeiStack in plain language. Each agent has its
  own identity, rights that you choose, and a record of every call.
  [Connect yours](#use-it-from-an-ai-assistant-mcp).
- **Built for CI.** The repository is also a GitHub Action: one line gives
  a job a running WeiStack and credentials for every client.
- **Safe by default.** It listens only on loopback, never passes an API
  request on to the real cloud, and its local certificate authority can
  sign only for the names WeiStack answers.

## Use it from an AI assistant (MCP)

Ask for what you want in plain language, and the assistant finds and calls
the right Huawei Cloud operations, on your machine:

> *Build a network with two servers behind a load balancer.*
>
> *Which servers can be reached from the internet?*
>
> *The shop is down. Find out why.*

`weistack mcp` is a [Model Context Protocol](https://modelcontextprotocol.io)
(MCP) server, and it comes with WeiStack. It works with any assistant that can
start a local MCP server.

**1. Start WeiStack, and make an agent** for the assistant:

```sh
weistack -iam=enforce                           # in one terminal
weistack agent create reader -policy readonly   # in another
```

This one can only read. To let it build things, use `-policy operator`.

**2. Connect your assistant** as that agent:

| Assistant | Command |
| --- | --- |
| Antigravity CLI | `agy mcp add weistack -- weistack mcp reader` |
| Claude Code | `claude mcp add weistack -- weistack mcp reader` |
| Codex CLI | `codex mcp add weistack -- weistack mcp reader` |
| Gemini CLI | `gemini mcp add weistack weistack mcp reader` |
| GitHub Copilot CLI | `copilot mcp add weistack -- weistack mcp reader` |

Desktop apps and other clients usually take the same thing as JSON, in their
MCP settings. If yours does not find `weistack`, give its full path:

```json
{"mcpServers": {"weistack": {"command": "weistack", "args": ["mcp", "reader"]}}}
```

**3. Ask it something.** You stay in control:

- **It can do only what you allow.** Each agent has its own identity and
  rights, and credentials that expire.
- **You can make it ask first.** With [approval rules](docs/approvals.md), a
  call such as a delete waits until you approve it.
- **You can stop it, and see what it did:** `weistack agent suspend reader`
  and `weistack audit tail`.

Nothing it does reaches the real cloud or costs money, so it is a safe place
to find out what an agent does with cloud rights.
[AI agents](docs/agents.md) has the tools, the settings and the limits.

## What it emulates

WeiStack emulates the **control plane**: the APIs that create, change,
list and delete resources. Every resource is tracked and reported as
Huawei Cloud would, but no virtual machine boots and no database serves
queries. OBS is the exception: objects are stored and served.

| Area | Service | What you get |
| --- | --- | --- |
| Compute | [ECS](docs/services/ecs.md) | Servers, flavors, actions (start, stop, reboot, resize), jobs, tags |
| | [IMS](docs/services/ims.md) | Public images, and private images of your servers |
| | [EVS](docs/services/evs.md) | Volumes, attachments, resizing and snapshots; every server disk is a volume |
| Networking | [VPC](docs/services/vpc.md) | VPCs, subnets, security groups and rules, ports |
| | [EIP](docs/services/eip.md) | Elastic IPs and shared bandwidths |
| | [NAT](docs/services/nat.md) | Public and private NAT gateways, SNAT and DNAT rules |
| | [ELB](docs/services/elb.md) | Dedicated load balancers: listeners, pools, members, health checks |
| Storage | [OBS](docs/services/obs.md) | Buckets, objects, multipart uploads, server-side encryption, over the OBS and S3 APIs |
| Database | [RDS](docs/services/rds.md) | MySQL and PostgreSQL instances |
| Security | [IAM](docs/services/iam.md) | Users, groups, access keys, tokens, roles, custom and IAM 5.0 policies, agencies, temporary credentials |
| | [STS](docs/services/iam.md#caller-identity) | Caller identity, authorization messages, assuming agencies |
| | [KMS](docs/services/kms.md) | Keys with real cryptography, data keys, rotation, grants, tags |
| | [CSMS](docs/services/csms.md) | Secrets, KMS-encrypted versions, stages, scheduled deletion, backup and restore, random passwords |
| | [KPS](docs/services/kps.md) | SSH key pairs, private key protection (vault or KMS), ECS association tasks |
| Management | [EPS](docs/services/eps.md) | The default enterprise project |
| | [CTS](docs/services/cts.md) | The audit log as traces: filters, paging, read traces and global services as configured; trackers (data trackers for OBS object events), key event notifications (stored), tags |
| | [Config](docs/services/rms.md) | Resources across services, their relationships and change history, the resource recorder |
| Application | [SMN](docs/services/smn.md) | Topics, attributes, tags, templates; subscriptions and signed HTTP delivery |

[Coverage](docs/coverage.md) lists every operation served, by service and
API version, with the IAM action that authorizes it. Each service's page
describes how it behaves and what it does not do yet.

## Quick start

**1. Install.** Download a binary from the
[releases](https://github.com/victor-akande/weistack/releases), or build
from source with `make build`. [Installing](docs/install.md) has each way,
with checksums.

**2. Start it.** At a terminal, WeiStack prints its address, the project
ID, and how to point clients at it:

```bash
weistack
```

On Windows PowerShell:

```powershell
weistack
```

Or run the image. As a proxy for the host, it needs
`WEISTACK_PROXY_PASSTHROUGH=all` to relay downloads such as Terraform's
providers (see [Installing](docs/install.md#the-docker-image)):

```bash
docker run -it --rm -p 127.0.0.1:8780:8780 \
  -e WEISTACK_PROXY_PASSTHROUGH=all victhedev/weistack:latest
```

On Windows PowerShell:

```powershell
docker run -it --rm -p 127.0.0.1:8780:8780 `
  -e WEISTACK_PROXY_PASSTHROUGH=all victhedev/weistack:latest
```

**3. Point your tools at it**, in another terminal. Send Huawei Cloud's
endpoints through WeiStack, trust its certificate authority, and load the
administrator's keys:

```bash
export HTTPS_PROXY=http://127.0.0.1:8780
curl -s -o ~/weistack-ca.pem http://127.0.0.1:8780/_weistack/ca
export SSL_CERT_FILE=~/weistack-ca.pem
export HW_REGION_NAME=ap-southeast-1 HW_ACCESS_KEY=any HW_SECRET_KEY=any
export TF_VAR_project_id=$(curl -s http://127.0.0.1:8780/_weistack/services \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["project_id"])')
```

On Windows PowerShell:

```powershell
$env:HTTPS_PROXY = "http://127.0.0.1:8780"
Invoke-WebRequest -UseBasicParsing -Uri http://127.0.0.1:8780/_weistack/ca -OutFile "$HOME\weistack-ca.pem"
Import-Certificate -FilePath "$HOME\weistack-ca.pem" -CertStoreLocation Cert:\CurrentUser\Root
$env:SSL_CERT_FILE = "$HOME\weistack-ca.pem"
$env:HW_REGION_NAME = "ap-southeast-1"
$env:HW_ACCESS_KEY = "any"
$env:HW_SECRET_KEY = "any"
$env:TF_VAR_project_id = (Invoke-RestMethod http://127.0.0.1:8780/_weistack/services).project_id
```

Any keys work by default. With `-iam=enforce`, load the administrator's
keys with `eval "$(weistack credentials)"`, and read the project ID with
`weistack admin GET services`, since the admin API then needs them too.

**4. Use it.** A Terraform configuration for Huawei Cloud needs only its
project ID and two settings that skip calls to the real cloud's website:

```hcl
terraform {
  required_providers {
    huaweicloud = { source = "huaweicloud/huaweicloud", version = "1.100.0" }
  }
}

variable "project_id" { type = string }

provider "huaweicloud" {
  project_id              = var.project_id
  skip_check_website_type = true
  skip_check_upgrade      = true
}

resource "huaweicloud_vpc" "app" {
  name = "app-vpc"
  cidr = "10.10.0.0/16"
}

resource "huaweicloud_obs_bucket" "assets" {
  bucket = "my-app-assets"
}
```

```bash
terraform init && terraform apply
terraform plan      # "No changes": WeiStack reports what was written
```

On Windows PowerShell:

```powershell
terraform init
terraform apply
terraform plan      # "No changes": WeiStack reports what was written
```

[Getting started](docs/getting-started.md) goes through the same steps
in more detail, with `curl` first and then keeping state across restarts.

## Connecting your tools

There are two ways to reach WeiStack:

- **As an HTTPS proxy (recommended).** Clients keep Huawei Cloud's real
  endpoints and send their traffic through WeiStack, which answers every
  host under `myhuaweicloud.com` itself. Nothing is configured per
  service, virtual-hosted OBS buckets work as in the cloud, and a service
  WeiStack does not emulate fails instead of reaching the real one.
- **By endpoint.** Clients that let you override endpoints but not set a
  proxy send plain HTTP to a path prefix, such as
  `http://127.0.0.1:8780/vpc`.

| Client | Set-up |
| --- | --- |
| Terraform (`huaweicloud` provider) | [Proxy](docs/clients.md#terraform) |
| Go SDK | [Proxy, set in code](docs/clients.md#go-sdk): it does not read `HTTPS_PROXY` |
| Python SDK | [Proxy](docs/clients.md#python-sdk) |
| OBS SDKs for Go and Python | [Proxy](docs/clients.md#obs-sdk-for-go) |
| AWS CLI and S3 SDKs | [Endpoint](docs/clients.md#aws-cli-and-s3-sdks) |
| KooCLI (`hcloud`) | [Proxy](docs/clients.md#koocli) |
| `curl` and scripts | Either |
| AI assistants (MCP clients) | [`weistack mcp`](#use-it-from-an-ai-assistant-mcp) |

[Connecting clients](docs/clients.md) has the exact set-up for each, and
how each one was checked.

## Ways to run it

The defaults suit one developer on one machine: everything in memory, any
credentials accepted, loopback only. Each of these changes one thing, and
they combine.

| You want to | Run | Read |
| --- | --- | --- |
| Keep state across restarts | `weistack -persist` | [Getting started](docs/getting-started.md#5-keep-state-across-restarts) |
| Check signatures and permissions as Huawei Cloud does | `weistack -iam=enforce` | [Checking credentials](docs/enforce.md) |
| Serve other machines on your network, over HTTPS | `weistack -lan` | [Other machines](docs/lan.md) |
| Test how your code handles failures and slow responses | `weistack admin POST faults ...` | [Injecting faults](docs/faults.md) |
| Hit a quota on purpose, or lift one | `weistack -quotas vpc.vpc=1` | [Quotas](docs/quotas.md) |
| See every resource and how they relate | `weistack admin GET inventory` | [Inventory](docs/inventory.md) |
| Script it | `weistack admin GET inventory -output json` | [Configuration, Output and exit codes](docs/configuration.md#output-and-exit-codes) |
| Let an AI agent use it, with rights of its own | `weistack mcp reader` | [AI agents](docs/agents.md) |
| Make chosen calls wait for your approval | `weistack approvals rules apply FILE` | [Approvals](docs/approvals.md) |
| Back up and restore the data | `weistack backup`, `weistack restore` | [Getting started](docs/getting-started.md#5-keep-state-across-restarts) |
| See who did what, and check nobody changed the record | `weistack audit tail`, `weistack audit verify` | [Audit log](docs/audit.md) |
| Run it in a GitHub Actions job | `uses: victor-akande/weistack@v0.8.0` | [In GitHub Actions](docs/github-action.md) |
| Run it as a service for a team (Linux and macOS only) | `weistack service install` | [Web-app example, step 1](examples/web-app/README.md#1-the-cloud-machine-weistack-as-a-service) |

In a workflow:

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: victor-akande/weistack@v0.8.0
    with:
      iam: enforce
  - run: terraform init && terraform apply -auto-approve
```

The action starts WeiStack for the rest of the job and exports the
proxy, the region, the project ID and the administrator's keys for
Terraform and the SDKs.

Every flag also has an environment variable, such as `WEISTACK_PERSIST=1`;
[Configuration](docs/configuration.md) lists them all, with the commands
and the admin API.

## Examples

[examples/](examples/README.md) lists them in learning order, with what each
one needs.

- **[A production-style web app](examples/web-app/README.md):** a
  three-tier stack with load balancer, servers, database, bucket, NAT and
  encryption keys, deployed step by step on a WeiStack shared by a team,
  with IAM enforced. Each person uses a different tool: Terraform, `curl`,
  KooCLI, the Python and Go SDKs, the AWS CLI and the GitHub Action. The
  stack is then operated, broken, recovered, tested in CI and torn down.
  CI runs the whole guide on every change.
- **[A bookshop's staging cloud, from Windows PowerShell](examples/windows-powershell/README.md):**
  a web shop's whole stack (network, firewalls, database, secrets, bucket,
  servers, load balancer, NAT, alerts) built and torn down command by
  command in Windows PowerShell 5.1, with no other tool installed. It
  then locks WeiStack down and signs every request, with Huawei's
  signature written in PowerShell. CI runs the whole guide on Windows in
  PowerShell 5.1 and 7.
- **[SSH keys and secrets, operated and audited](examples/keys-and-secrets/README.md):**
  a bastion whose key pair KPS keeps, and an API token CSMS keeps. The app
  reads the token and the deployer rotates it. The operator checks
  everything but cannot read the token, and the administrator audits the
  account from the inventory, following one request through the log by
  its trace ID. Every tool is used, and CI runs the whole guide.
- **[An AI agent's session, audited end to end](examples/agent-audit/README.md):**
  an agent with a narrow policy and 15-minute credentials builds a
  network and hits a denial. A reviewer reconstructs the session from
  CTS, and the administrator follows a request through WeiStack's audit
  log, verifies it, and catches an edit. CI runs the whole guide.
- **[AI agents run staging safely, and on the record](examples/agents-on-the-record/README.md):**
  WeiStack runs as a service, each agent has an OS user of its own, and
  `weistack doctor` proves that it cannot reach the administrator's keys.
  An agent opens SSH to the internet: Config's notification raises an
  alert, and the operator finds who did it, why and which server it
  exposed. It needs only Python and `jq`, and has a variant without root.
  CI runs the whole guide on Linux and macOS.
- **[Approve before delete](examples/approve-before-delete/README.md):**
  a real AI agent, Claude Code, looks after a database. It restarts it by
  itself, but its delete waits until you have read the exact call and typed
  `yes`. The `yes` works once, and the audit log says who asked and who
  approved. On Linux, macOS and Windows. It needs v0.8.0. CI runs the same
  steps on all three, with a script in place of the AI model.
- **[Who approved this?](examples/who-approved-this/README.md):**
  three people share the administrator's keys, and one of them lets an AI
  agent delete the payroll database. The log says only `admin`. Then each gets
  a passkey, a `yes` with the shared keys no longer counts, and the log names
  who agreed. One loses a phone, and it stops counting. It needs v0.9.0 and
  two devices that can keep a passkey, so CI does not run it.
- **[The night Johannesburg went dark](examples/region-failover/README.md):**
  a ticket shop in two regions, from one Terraform module, with encrypted
  backups in the second. A fault takes the first region down, and the
  operator fails over by hand, measures the downtime and the lost orders,
  reads in the audit log who did what, and fails back. It needs v0.8.0.
  CI runs the whole guide on Linux and macOS.
- **[No room at the inn](examples/no-room-at-the-inn/README.md):**
  the Christmas story, played on a cloud in 15 minutes. The inn is a
  network whose quota is full, the manger a bucket, and the angel's news a
  message to a topic. Wise men with passes that expire bring gifts to the
  child Jesus, a Deny keeps Herod out, and the audit log tells who came.
  A good first example. CI runs the whole guide on Linux and macOS.
- **[Keeping watch by night](examples/keeping-watch-by-night/README.md):**
  the shepherds' Christmas, in 10 minutes. The flock is three servers
  behind a load balancer. One goes missing, the search fails until you try
  again, and then the shepherds find the child in the manger. It needs only
  `curl` and `jq`. CI runs the whole guide on Linux and macOS.
- **[The road to Egypt](examples/the-road-to-egypt/README.md):**
  Joseph's Christmas, in 10 minutes. A record of the child is encrypted with
  a KMS key, carried by night to another region with a key of its own, and
  the old key is disabled, so that the copy left behind stays closed. CI
  runs the whole guide on Linux and macOS.
- **[Three Antigravity agents, one change, one revoked](examples/antigravity-agent/README.md):**
  a builder, a reviewer and a fixer, each a WeiStack agent in the
  Antigravity CLI, take a change from build to approval. Tags carry the
  work between them, and tag conditions keep each to its job. The builder
  is revoked mid-task, and the administrator reads back what each agent
  did. A script runs and checks every step; it needs a model, so CI does
  not run it.
- **[Codex as an agent, from read-only to tag-confined to throttled](examples/codex-agent/README.md):**
  the Codex CLI investigates an incident with read-only rights, then
  works with rights confined to its team's tags: it is refused on
  another team's server, and suspended by the circuit breaker when it
  keeps trying. A batch runs at the agent's rate limit, and the
  administrator reads it all back. A script runs and checks every step;
  it needs a model, so CI does not run it.
- **[The Terraform scenario](test/terraform):** the stack CI applies,
  re-plans and destroys on every change, with the provider settings
  WeiStack needs.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Getting started](docs/getting-started.md) | From a fresh clone to Terraform creating resources, in ten minutes |
| [Installing](docs/install.md) | Release binaries, the Docker image, building from source, running as a service |
| [Running as a service](docs/service.md) | `weistack service install`, `-service` operator commands, restore, CA rotation and uninstall (Linux and macOS only) |
| [Isolation](docs/isolation.md) | `weistack doctor`: check, as an agent's OS user, that it cannot reach WeiStack's keys, data or process |
| [Connecting clients](docs/clients.md) | The set-up for each SDK and tool, and trusting WeiStack's CA |
| [Configuration](docs/configuration.md) | Every flag and environment variable, the commands, routing, and the admin API |
| [Checking credentials](docs/enforce.md) | `-iam=enforce`: signatures, tokens, permissions, and the errors |
| [AI agents](docs/agents.md) | `weistack agent` and `weistack mcp`: identities, rights, the MCP tools, and stopping an agent |
| [Approvals](docs/approvals.md) | Calls that wait until a person approves them |
| [Other machines](docs/lan.md) | `-lan`: serving your network over HTTPS |
| [Injecting faults](docs/faults.md) | Failing lifecycles and requests on purpose |
| [Quotas](docs/quotas.md) | Every limit, its default, and how to change it |
| [Inventory](docs/inventory.md) | Every resource and how they relate, in one call |
| [Audit log](docs/audit.md) | Every request and change, hash-chained: what is kept, `weistack audit`, and its threat model |
| [In GitHub Actions](docs/github-action.md) | The action's inputs, outputs and examples |
| [Coverage](docs/coverage.md) | Every operation served, with its IAM action |
| [Services](docs/services) | How each service behaves, and its gaps |
| [Architecture](docs/architecture.md) | How WeiStack is put together |
| [Threat model](docs/threat-model.md) | What WeiStack protects, and what it leaves to you |

## Upgrades and your data

Data kept with `-persist` by any release opens in every later release,
which upgrades it on start. CI checks this on every change against data
written by each released version's own binary. A release refuses data
written by a newer one and leaves it untouched, so going back never
damages it. Take a copy before upgrading with `weistack backup`.

Releases follow [semantic versioning](https://semver.org). Until 1.0, a
minor release can change behaviour to match Huawei Cloud more closely;
its release notes say what changed and what to do.

## Security

WeiStack is for development and tests, not for production data. It
listens only on loopback unless you ask for more, and `-lan` serves other
machines only over HTTPS, checking every request's credentials.
[The threat model](docs/threat-model.md) says what WeiStack protects and
what it leaves to you. Report vulnerabilities privately, as
[SECURITY.md](SECURITY.md) explains.

## Contributing

Issues and pull requests are welcome. Anywhere WeiStack knowingly behaves
differently from Huawei Cloud is a bug: please open an issue.
[CONTRIBUTING.md](CONTRIBUTING.md) describes the workflow and conventions,
[Architecture](docs/architecture.md) how the code fits together, and
[Adding a service](docs/adding-a-service.md) how a service plugs in.

```bash
make check           # formatting, vet, lint, and tests with the race detector
make test-sdk        # drive a real emulator with Huawei's official Go SDK
make test-terraform  # apply, re-plan and destroy a stack with the Terraform provider
make help            # every target
```

On Windows PowerShell:

```powershell
gofmt -s -l .
go vet ./...
golangci-lint run
go test -race -shuffle=on ./...
Push-Location test\sdk; go vet ./...; go test -count=1 -timeout 5m ./...; Pop-Location
```

## Licence

[Apache-2.0](LICENSE). Huawei, Huawei Cloud and the names of its services
are trademarks of Huawei Technologies Co., Ltd., used here only to say
what WeiStack is compatible with.
