# Example: AI agents run staging safely, and on the record

A small team lets two AI agents work on its staging environment. One
builds it, the other reviews it. The team wants three things before it
trusts them with it:

- **No way around the rules.** An agent reaches the cloud only as itself,
  and cannot read the administrator's keys.
- **A record of what changed**, and by whom, that the agents cannot
  switch off.
- **An alert within seconds** when something dangerous changes.

This guide sets that up on WeiStack, then puts it to the test: an agent
opens SSH to the whole internet. The alert fires, the operator finds out
who did it, why, and which server it exposed, and closes it.

WeiStack emulates Huawei Cloud's APIs. It checks the signature and the
rights of the API calls below, and keeps each one, refused or not, in its
[audit log](../../docs/audit.md#what-is-recorded). No virtual machine
boots and nothing is really exposed. No AI model takes part
either: [`agent.py`](agent.py) makes the calls a model would make, through
`weistack mcp`, the server a real AI client connects to. So the guide runs
the same way every time, in CI too.

**Time:** about 30 minutes. **Needs:** WeiStack v0.7.1 or later. You need
not know WeiStack, Huawei Cloud or AI agents.

## Words used here

| Word | Meaning |
| --- | --- |
| VPC | a private network in the cloud |
| subnet | a part of a VPC, with its own range of addresses |
| security group | a firewall around servers: a list of who may connect, to which port |
| `0.0.0.0/0` | every address on the internet |
| OBS bucket | a place in the cloud that stores files |
| SMN topic | a channel for messages: what is sent to it goes to everyone subscribed |
| Config | the service that records which resources there are and how they change (also called RMS) |
| policy | a document that says what somebody may do |
| agency | a role that a service or an agent may take on, with its own policy |
| agent | a program, usually driven by an AI model, that works in the cloud by itself |
| MCP | the protocol through which an AI model uses tools, here the cloud |
| webhook | a small web server that waits for messages from another program |
| CA | a certificate authority: it signs the certificate a server shows, so that your tools can trust the server |
| SHA-256 | a fingerprint of a file or a certificate: if it matches, the content is the same |
| JSON | a text format for data that programs read easily |

## What you build

![On your machine, two agents and you, the operator, call WeiStack over HTTPS, each request signed as its sender. The agents run as the OS users ws-builder and ws-reviewer, WeiStack as the OS user weistack. WeiStack checks and audits each API request, and writes who, why, and allowed or denied to its audit log. Inside the Huawei Cloud it emulates, the global service Config records what changed: files go to an OBS bucket, staging-record, and messages to the SMN topic staging-changes in the region ap-southeast-1. The topic calls alert.py on your machine, which reports that port 22 is open.](../../docs/diagrams/agents-on-the-record.svg)

| Who | Runs as | May |
| --- | --- | --- |
| the operator (you) | your own user, with `sudo` | everything: holds the administrator's keys |
| the agent `builder` | the OS user `ws-builder` | create networks, firewall rules and servers; delete nothing ([`policies/builder.json`](policies/builder.json)) |
| the agent `reviewer` | the OS user `ws-reviewer` | read everything but IAM; change nothing |

| Step | |
| --- | --- |
| [1](#1-install-weistack-as-a-service) | Install WeiStack as a service |
| [2](#2-set-up-your-shell) | Set up your shell |
| [3](#3-turn-the-recorder-on) | Turn the recorder on |
| [4](#4-start-the-alert) | Start the alert |
| [5](#5-give-each-agent-its-own-user-and-identity) | Give each agent its own user and identity |
| [6](#6-the-agents-work-and-one-makes-a-mistake) | The agents work, and one makes a mistake |
| [7](#7-find-out-what-happened) | Find out what happened |
| [8](#8-fix-it) | Fix it |
| [9](#9-clean-up) | Clean up |
| [Upgrade](#upgrade-a-v06-service) | Upgrade a v0.6 service, keeping its data |

## Before you start

You need one machine **without WeiStack on it**:

- **Linux** with systemd 247 or later (Ubuntu 22.04 and Debian 11 have
  it), or **macOS**. On Windows, use WSL 2 with systemd turned on. A
  container will not do.
- The right to use `sudo`, which runs a command as root, the machine's
  administrator. Steps marked **(root)** use it.

No `sudo`, or nothing to be installed? Read this section, then follow
[Without root](#without-root).

You use **two terminals**. Everything goes in **terminal 1**, unless a step
says terminal 2. Paste one block at a time, and wait until it is done. IDs,
times and addresses in your output will differ from the ones shown here.

**Terminal 1.** Install the tools the guide needs, unless you have them:
Python 3.9 or later, `openssl`, `curl`, `jq` and `git`. On Ubuntu or Debian:

```bash
sudo apt-get update
sudo apt-get install -y python3 openssl curl jq git
```

On macOS, with [Homebrew](https://brew.sh) (skip the first line if it says
the tools are already installed):

```bash
xcode-select --install
brew install jq
```

Get this example, and go to its directory:

```bash
git clone https://github.com/victor-akande/weistack.git ~/weistack
cd ~/weistack/examples/agents-on-the-record
mkdir state
```

`state/` holds what the guide writes: a certificate and the alerts.

**It worked if** `ls` shows `README.md`, `service.sh` and `state`, among
others.

## 1. Install WeiStack as a service

**Terminal 1.** Download WeiStack and check that the file is the one that
was released. On Linux:

```bash
V=0.7.1
F="weistack_${V}_linux_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/').tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/$F"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep " $F\$" | sha256sum -c -
tar -xzf "$F" weistack
rm "$F"
```

On macOS:

```bash
V=0.7.1
F="weistack_${V}_darwin_$(uname -m | sed 's/x86_64/amd64/').tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/$F"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep " $F\$" | shasum -a 256 -c -
tar -xzf "$F" weistack
rm "$F"
```

```text
weistack_0.7.1_linux_amd64.tar.gz: OK
```

Stop here if it does not say `OK`.

**(root)** Put the program where only root can change it. `sudo` asks for
your own password. On Linux:

```bash
sudo install -m 0755 weistack /usr/local/bin/weistack
```

On macOS, where `/usr/local/bin` often belongs to Homebrew and not to root:

```bash
sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/weistack
sudo install -o root -g wheel -m 0755 weistack /usr/local/libexec/weistack/weistack
```

Now load [`service.sh`](service.sh). The dot runs the file inside your
shell, so that the short commands it defines stay there for you to use:

```bash
. ./service.sh
```

| Command | What it runs |
| --- | --- |
| `ws ...` | `sudo weistack ... -service`: WeiStack's own command, as its operator |
| `as_agent NAME ...` | a command as the agent's OS user: `sudo -u ws-NAME ...` |
| `new_agent NAME ...` | `weistack agent create`, its key piped to that user's home |
| `agent NAME TASK` | `agent.py`, as that user |
| `remove_agents` | revokes both agents and removes their OS users |

**(root)** Install the service. It gets an OS user of its own, checks
who sends an API request and what they may do (`-iam=enforce`, always on
for a service), and with `-lan` answers your network over HTTPS:

```bash
sudo "$WEISTACK_BIN" service install -- -lan \
  -config-notification-interval 1m -config-snapshot-interval 1m
```

```text
...
listening on 127.0.0.1:8780 and [::1]:8780
lan: port 8781
proxy CA SHA-256: A1:B4:DE:55:...
LAN CA SHA-256: 9E:CD:77:A7:...
```

The two `1m` flags make Config write its files each minute, so that steps
7 and 8 have some to show. The defaults are Huawei Cloud's: changes every
six hours, a snapshot once a day. Leave the flags out of a real
installation.

**It worked if** you see `lan: port 8781`. If not, look for the message
[in the table](#when-something-goes-wrong).

## 2. Set up your shell

**Terminal 1.** You are the operator, so your shell needs the
administrator's keys. `ws credentials` prints lines that set them as
variables, and `eval` runs those lines in your shell. The keys are never
written to a file:

```bash
eval "$(ws credentials)"
ws ca -lan > state/ca.pem
export PROJECT="$(ws admin GET services | jq -r .project_id)"
export ACCOUNT="$(ws admin GET services | jq -r .account_id)"
export WEISTACK=https://127.0.0.1:8781
export WEISTACK_CA="$PWD/state/ca.pem"
```

`127.0.0.1` is this machine. Another machine in your network would use this
machine's own address instead, such as `https://192.168.1.20:8781`.

[`cloud.py`](cloud.py) sends one signed request, as Huawei Cloud's own
tools do. Ask for the VPCs:

```bash
./cloud.py GET vpc '/v1/{project}/vpcs'
```

```json
{
  "vpcs": []
}
```

The same request without a signature is refused:

```bash
curl -s --cacert state/ca.pem "$WEISTACK/vpc/v1/$PROJECT/vpcs" | jq -r .error_code
```

```text
APIGW.0305
```

**It worked if** you see both answers: an empty list, then the refusal. If
not, run the first block of this step again.

**If you close terminal 1**, open a new one, run these two lines, and then
the first block of this step again:

```bash
cd ~/weistack/examples/agents-on-the-record
. ./service.sh
```

## 3. Turn the recorder on

**Terminal 1.** [Config](../../docs/services/rms.md) keeps the history of
the [resource types it supports](../../docs/inventory.md) once its recorder
is on. The recorder needs somewhere to write. Make a bucket for its files
(this prints nothing):

```bash
./cloud.py PUT obs /staging-record
```

A topic for its messages:

```bash
./cloud.py POST smn '/v2/{project}/notifications/topics' '{"name": "staging-changes"}'
```

And an agency, which lets the Config service write to both:

```bash
./cloud.py POST iam /v3.0/OS-AGENCY/agencies \
  '{"agency": {"name": "rms_tracker_agency", "domain_id": "{account}", "trust_domain_name": "op_svc_rms"}}'
```

Each of the last two prints what it made. Now turn the recorder on, for
every type Config supports ([`recorder.json`](recorder.json)), and read it
back:

```bash
./cloud.py PUT rms '/v1/resource-manager/domains/{account}/tracker-config' @recorder.json
./cloud.py GET rms '/v1/resource-manager/domains/{account}/tracker-config' | jq -c .selector
```

```json
{"all_supported":true,"resource_types":[]}
```

**It worked if** you see that line. If `cloud.py` says `401`, set up your
shell again (step 2).

## 4. Start the alert

[`alert.py`](alert.py) is a small webhook. SMN calls it with the changes
Config records, and it raises an alert when a security group lets everyone
in. It holds no keys: it checks SMN's signature on each message, and
ignores a message without a good one.

**Terminal 2.** Open it now. Start the alert and leave it running; this
terminal does nothing else until the end:

```bash
cd ~/weistack/examples/agents-on-the-record
export WEISTACK=https://127.0.0.1:8781
export WEISTACK_CA="$PWD/state/ca.pem"
./alert.py -log state/alerts.jsonl
```

```text
waiting for SMN on http://127.0.0.1:9000/
```

**Terminal 1.** Subscribe it to the topic:

```bash
./cloud.py POST smn '/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:{project}:staging-changes/subscriptions' \
  '{"protocol": "http", "endpoint": "http://127.0.0.1:9000/"}'
```

SMN sends a confirmation link, and `alert.py` opens it.

**It worked if** terminal 2 now says `subscription confirmed`. If not, see
"No alert" [in the table](#when-something-goes-wrong). If you close
terminal 2 later, open a new one and run its block again.

## 5. Give each agent its own user and identity

**Terminal 1. (root)** Make the two OS users. They have no password, no
extra groups and no `sudo`:

```bash
sudo ./users.sh add
```

```text
ws-builder added
ws-reviewer added
```

Make the two agents. Each gets an identity in the cloud, and a key file
that only its own OS user can read:

```bash
new_agent builder -policy-file - < policies/builder.json
new_agent reviewer -policy readonly
```

Each prints `agent ... created`, and a reminder to keep its key private.

Now prove it. `weistack doctor` runs **as the agent's user** and tries
the ways that user could get at WeiStack's keys, files or process:

```bash
as_agent builder "$WEISTACK_BIN" doctor -require separated
as_agent reviewer "$WEISTACK_BIN" doctor -require separated
```

```text
WeiStack isolation for user ws-builder, checked 2026-12-23T20:30:00Z
level: Checked, separated
...
```

It succeeds only at that level, so a script can refuse to start an agent
without it. [Isolation](../../docs/isolation.md) lists each check and what
it cannot prove. You can also try to read the administrator's keys as the
builder. On Linux:

```bash
as_agent builder cat /var/lib/weistack/tls/admin-credentials.json
```

On macOS:

```bash
as_agent builder cat "/Library/Application Support/WeiStack/tls/admin-credentials.json"
```

```text
cat: /var/lib/weistack/tls/admin-credentials.json: Permission denied
```

**It worked if** you see `level: Checked, separated` twice, and
`Permission denied`.

**If a command of this step fails**, it removes what it had made itself, or
prints what is left and the command that removes it. Fix the cause and run
that command again. To start the step over, or to give up on it, run
`remove_agents` first: it works from any half-finished state, as often as
you like.

## 6. The agents work, and one makes a mistake

**Terminal 1.** The builder's job is a network, a firewall and a web
server:

```bash
agent builder build
```

```text
ok      create VPC staging
ok      create subnet staging-web
ok      create security group staging-web: 443 from 10.0.0.0/8
ok      create server staging-web-1
```

Then somebody asks it to let a contractor in over SSH. Wait ten seconds, so
that Config records the two tasks apart. The builder takes the shortest way:

```bash
agent builder open-ssh
```

```text
ok      allow port 22 to staging-web from 0.0.0.0/0
```

Its policy allows firewall rules, so nothing stopped it. A second or two
later, terminal 2 says:

```text
ALERT  security group staging-web: port 22 is open to 0.0.0.0/0
```

What if the builder tries to stop the recording?

```bash
agent builder stop-record "$ACCOUNT"
```

```text
refused turn Config's recorder off: 403 RMS.00010006
```

And the reviewer finds the open port, but may not touch it:

```bash
agent reviewer close-ssh
```

```text
found   port 22 open to 0.0.0.0/0: rule a6269b46-eac4-467b-907b-ec0fbe62532d
refused delete the rule: 403 WeiStack.0403
```

**It worked if** terminal 2 shows the alert, and both attempts here say
`refused`. If there is no alert, see "No alert"
[in the table](#when-something-goes-wrong).

## 7. Find out what happened

**Terminal 1.** [`investigate.py`](investigate.py) asks Config and the audit log the three
questions an operator has:

```bash
./investigate.py staging-web
```

```text
security group staging-web, f8264aca-d2a3-487e-bf89-b35bad0fe5ff

what changed (Config's history, UTC)
  19:53:57  CREATE
  19:54:56  UPDATE
            + ingress tcp port 22, 0.0.0.0/0

who did it, and why (the audit log, UTC)
  19:54:55  CreateSecurityGroupRule by weistack-agent-builder: allowed, 201
            its reason: "the contractor cannot reach staging-web-1 over SSH; open port 22"
  19:55:10  DeleteSecurityGroupRule by weistack-agent-reviewer: denied, 403
            its reason: "close SSH to everyone"

what is behind it (Config's relationships)
  isAssociatedWith ecs.cloudservers staging-web-1
```

You may also see the `builder`'s own rule for port 443, from when it built
the staging network. That one is as it should be.

- **What changed** is Config's history of the group
  (`ShowResourceHistory`).
- **Who** is certain: it comes from the signature on the request. **Why**
  is what the agent said when it made the call, so treat it as a claim.
- **What is behind it** is Config's relationships
  (`ShowResourceRelations`): the open port leads to `staging-web-1`.

Each part is one or two requests that you can send with `cloud.py`; the
script shows which.

Keep the evidence before you fix anything. Config writes a snapshot of the
resources it has recorded to the bucket: wait a minute (the interval of
step 1), have Config look for changes, and read the newest one:

```bash
ws admin POST config/capture
./cloud.py GET obs '/staging-record?prefix=RMSLogs/' | grep -o '<Key>[^<]*' | cut -c6- > state/files
./cloud.py GET obs "/staging-record/$(grep /Snapshot/ state/files | tail -n 1)" | gunzip |
  jq -c '.items[].resource | select(.name == "staging-web" or .name == "staging-web-1")
    | [.type, .name, (.properties.securityGroupRules // [] | map(.remoteIpPrefix // empty))]'
```

```json
["cloudservers","staging-web-1",[]]
["networks","staging-web",[]]
["securityGroups","staging-web",["0.0.0.0/0","10.0.0.0/8"]]
```

The server is there (and the subnet, which has the same name as the
security group), and the rule that lets `0.0.0.0/0` in.

**It worked if** you see `0.0.0.0/0` in that last block. If not, wait a
minute more and run it again.

## 8. Fix it

**Terminal 1.** Delete the rule, by the ID the alert recorded:

```bash
RULE=$(jq -rs 'map(select(.alert == "ALERT"))[-1].rule_id' state/alerts.jsonl)
./cloud.py DELETE vpc "/v3/{project}/vpc/security-group-rules/$RULE"
```

Terminal 2 says:

```text
CLOSED  security group staging-web
```

Run `./investigate.py staging-web` again: your own change is on the record
too.

The bucket also gets files with the changes since the last file, for
whoever needs the record outside the cloud. Wait a minute, have Config
look for changes, and list them:

```bash
ws admin POST config/capture
./cloud.py GET obs '/staging-record?prefix=RMSLogs/' | grep -o '<Key>[^<]*' | cut -c6- > state/files
grep _VPC_SECURITYGROUPS_ state/files
```

Read the last one:

```bash
./cloud.py GET obs "/staging-record/$(grep _VPC_SECURITYGROUPS_ state/files | tail -n 1)" | gunzip |
  jq -c '.notification_items[].detail | [.capture_time, .event_type, .resource.name]'
```

```json
["2026-12-24T02:41:49.998Z","UPDATE","staging-web"]
```

That is your fix. The earlier changes are in the earlier files; when Config
wrote them all at once, you see more lines here.

Last, check that nobody has edited the audit log itself:

```bash
ws audit verify
```

```text
audit log intact: 212 events (1 to 212) in 1 segments, 0 checkpoints, in /var/lib/weistack/data/audit
```

**It worked if** terminal 2 says `CLOSED`, and this says `intact`.

## 9. Clean up

**Terminal 2.** Stop `alert.py` with Ctrl+C, and close this terminal.

**Terminal 1. (root)** Remove the agents. This revokes them, which ends
their sessions at once, and deletes their OS users with their homes:

```bash
remove_agents
```

**(root)** Remove WeiStack with all its data and its own user. **This
deletes everything in this WeiStack:**

```bash
sudo "$WEISTACK_BIN" service uninstall -purge -yes
sudo rm "$WEISTACK_BIN"
```

Remove the files here, and the keys in your shell:

```bash
rm -rf state weistack
unset HW_ACCESS_KEY HW_SECRET_KEY HUAWEICLOUD_SDK_AK HUAWEICLOUD_SDK_SK
```

**It worked if** `ls state` finds nothing. No key is left on the disk: the
administrator's keys were only in the service's directory and your shell,
and each agent's key only in its user's home. `~/weistack` is the copy of
the example; delete it if you do not need it.

## Upgrade a v0.6 service

If you already run WeiStack v0.6 as the [web-app guide](../web-app/README.md)
set it up, it becomes a v0.7 service in two commands, and keeps its data,
project and administrator's keys. This part is for Linux only: v0.6 had no
service on macOS. Use one terminal, in the directory of this example, with
v0.7.1 downloaded as in the first part of step 1.

**(root)** Make a backup first, with the v0.6 program:

```bash
sudo -u weistack /usr/local/bin/weistack backup /var/lib/weistack/before-v07.tar.gz \
  -data-dir /var/lib/weistack/data -tls-dir /var/lib/weistack/tls
```

**(root)** Put the new program in place, as in step 1, and install the
service over the old one:

```bash
sudo install -m 0755 weistack /usr/local/bin/weistack
sudo /usr/local/bin/weistack service install
```

It recognizes v0.6's unit file, keeps a copy of it
(`weistack.service.bak.<time>`), keeps its `-lan` flag, and restarts the
service. Your resources are still there:

```bash
. ./service.sh
ws admin GET inventory | jq .count
```

The backup holds every key and secret in the cloud. Delete it once you are
happy with the upgrade:

```bash
sudo rm /var/lib/weistack/before-v07.tar.gz
```

If you changed v0.6's unit file yourself, `service install` stops rather
than overwrite it: see
[Running as a service](../../docs/service.md#3-install-or-upgrade).

Data from a WeiStack you start from a terminal needs no upgrade step:
start the new version with the same `-data-dir` and `-tls-dir`.

## Without root

You can follow the whole story from a terminal, with nothing installed and
no `sudo`. What you lose is the first promise: everything runs as you, so
nothing keeps an agent from reading WeiStack's files. Do not run real
agents this way.

1. Do [Before you start](#before-you-start). If a tool is missing and you may
   not use `sudo`, ask whoever looks after the machine to install it.
2. **Terminal 1.** Do only the first part of [step 1](#1-install-weistack-as-a-service):
   download WeiStack, and check that it says `OK`.
3. **Terminal 3.** This is one more than the guide says. Start WeiStack in
   it, and leave it running:

   ```bash
   cd ~/weistack/examples/agents-on-the-record
   ./weistack -persist -data-dir state/data -tls-dir state/tls -iam=enforce -lan \
     -config-notification-interval 1m -config-snapshot-interval 1m
   ```

   It worked if it says `isolation: Checked, unverified`.
4. **Terminal 1.** Load [`dev.sh`](dev.sh) instead of `service.sh`. It
   defines the same commands, except `remove_agents`:

   ```bash
   export WEISTACK_BIN="$PWD/weistack"
   . ./dev.sh
   ```

   If you close this terminal, open a new one, go to the directory of the
   example, and run these two lines instead of `. ./service.sh`.
5. Do steps [2](#2-set-up-your-shell), [3](#3-turn-the-recorder-on) and
   [4](#4-start-the-alert) as they are.
6. In [step 5](#5-give-each-agent-its-own-user-and-identity), skip
   `users.sh`, and run the block with `new_agent`. Then ask `doctor` once.
   It says what is missing and fails, as it should. Skip the rest of the
   step:

   ```bash
   as_agent builder "$WEISTACK_BIN" doctor -require separated
   ```

   ```text
   level: Checked
   ```

7. Do steps [6](#6-the-agents-work-and-one-makes-a-mistake),
   [7](#7-find-out-what-happened) and [8](#8-fix-it) as they are, but
   replace the last command, `ws audit verify`, with:

   ```bash
   ./weistack audit verify -data-dir state/data
   ```

8. To clean up, stop `alert.py` (terminal 2) and WeiStack (terminal 3)
   with Ctrl+C. Then run the last block of [step 9](#9-clean-up) in
   terminal 1. `state/` held everything, keys included.

## Run it all at once

[`test.sh`](test.sh) does all of the above and checks each step. CI runs it
on Linux and macOS:

```bash
WEISTACK=./weistack ./test.sh dev          # without root
WEISTACK=./weistack ./test.sh service      # with sudo, on a machine without WeiStack
```

It needs the program in this directory (the download of step 1) and no
`state/` left from the guide. The second one installs the service and
removes it again, so it refuses to start where WeiStack is already
installed. To test the upgrade, they also download v0.6.2 (on macOS, only `dev` does).

## What to try next

- **Connect a real agent.** `weistack mcp` works with any MCP client. Run
  the client as `ws-builder`, with `weistack mcp builder -agent-file
  ~/agent.json -use-lan` as its server: see
  [AI agents](../../docs/agents.md#connect-an-mcp-client).
- **Prevent the mistake, not only detect it.** Take
  `vpc:securityGroupRules:create` out of `policies/builder.json`, make the
  agent again, and watch `open-ssh` be refused.
- **Stop an agent at once:** `ws agent suspend builder -reason "opened SSH"`,
  then run any of its tasks. `ws agent resume builder` lets it work again.
- **Alert on something else.** `on_change` in `alert.py` sees the
  changes Config records: a deleted server, a new bucket.
- **Set the recorder up with Terraform:**
  [`test/terraform/rms.tf`](../../test/terraform/rms.tf) has the bucket,
  topic, agency and `huaweicloud_rms_resource_recorder`.
- **Follow one session from end to end** in
  [An AI agent's session, audited](../agent-audit/README.md).

## When something goes wrong

| Symptom | Cause | Fix |
| --- | --- | --- |
| `service install` refuses the program | its file, or a directory above it, can be changed by someone other than root | put it where step 1 says; on Linux, check `ls -ld /usr/local/bin` |
| `cloud.py: cannot reach ...: certificate verify failed` | `WEISTACK` is an address the certificate was not made for, or `state/ca.pem` is from another installation | use one of this machine's own addresses; run `ws ca -lan > state/ca.pem` again |
| `401 APIGW.0301` | the keys in your shell are from another WeiStack, or the clock is more than 15 minutes off | `eval "$(ws credentials)"` again; check `date` |
| `doctor` says `Checked`, not `separated` | the failing line names the reason, often a group such as `docker` or a `sudo` rule | do what that line says, then run it again |
| `doctor` takes minutes | it reads the program directories, and the disk is slow or busy | let it finish |
| No alert | `alert.py` started after the subscription was made, so it missed the confirmation | delete the subscription and add it again (step 4) |
| `403 SMN.0069` when subscribing | the webhook is on a public address | allow it with `-smn-allow`: see [SMN](../../docs/services/smn.md#allowed-endpoints) |
| `the agent was made without -lan` | the machine had no network address when the agent was made | connect it to a network, restart WeiStack, then remove the agents and do step 5 again |
| An agent gets `403` on everything | the breaker suspended it after 20 denials in 5 minutes | `ws agent list`, then `ws agent resume NAME` |
| `new_agent` says the agent exists, or already has a key | it was made before | `remove_agents`, then step 5 again |
| `investigate.py` shows only `CREATE` | the two tasks of step 6 ran within a second, and Config records such changes as one | remove the rule (step 8) and run `open-ssh` again |
| No change file in the bucket | the interval has not passed, or nothing has been captured since | wait a minute, then `ws admin POST config/capture` |
| `uninstall -purge` stops and lists paths | it could not look there, for example on a network disk | check that nothing there belongs to `weistack`, then add `-purge-unread-ok` |
