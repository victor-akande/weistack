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

**Time:** about 20 minutes. **Needs:** WeiStack v0.7.0 or later.

## What you build

```text
  your machine
 ┌───────────────────────────────────────────────────────────────────────┐
 │  OS user ws-builder ──┐                                               │
 │  OS user ws-reviewer ─┤ HTTPS, each signed as itself                  │
 │  you, the operator ───┤                                               │
 │                       ▼                                               │
 │  OS user weistack:  WeiStack  (checks and audits each API request)    │
 │                       │                                               │
 │                       ├─ Config records what changed                  │
 │                       │    ├─▶ OBS bucket staging-record (files)      │
 │                       │    └─▶ SMN topic staging-changes              │
 │                       │              └─▶ alert.py: "port 22 is open"  │
 │                       └─ audit log: who, why, allowed or denied       │
 └───────────────────────────────────────────────────────────────────────┘
```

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

You need one machine:

- **Linux** with systemd 247 or later (Ubuntu 22.04 and Debian 11 have
  it), or **macOS**. On Windows, use WSL 2 with systemd turned on, or the
  [variant without root](#without-root).
- `sudo` rights. Steps marked **(root)** use them. If you have none, or do
  not want to install anything, follow [Without root](#without-root).
- [Python](https://www.python.org/downloads/) 3.9 or later, `openssl`,
  `curl` and [`jq`](https://jqlang.org/download/). Nothing else: the
  scripts use Python's standard library only.
  - Ubuntu or Debian: `sudo apt-get install -y python3 openssl curl jq git`
  - macOS: `xcode-select --install`, and `brew install jq` if you do not have it

Get this example. Every command from here on runs in its directory:

```bash
git clone https://github.com/victor-akande/weistack.git ~/weistack
cd ~/weistack/examples/agents-on-the-record
mkdir state
```

`state/` holds what the guide writes: a CA certificate and the alerts. Git
ignores it.

## 1. Install WeiStack as a service

**(root)** Download the release, check it, and put it where only root can
change it. Pick your platform's first line:

```bash
P=linux_amd64      # or: linux_arm64, darwin_arm64 (Apple silicon), darwin_amd64
V=0.7.0
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/weistack_${V}_$P.tar.gz"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep "_$P.tar.gz" | shasum -a 256 -c -   # or: | sha256sum -c -
tar -xzf "weistack_${V}_$P.tar.gz" weistack
```

```text
weistack_0.7.0_linux_amd64.tar.gz: OK
```

Linux:

```bash
sudo install -m 0755 weistack /usr/local/bin/weistack
```

macOS (its `/usr/local/bin` often belongs to Homebrew, not to root):

```bash
sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/weistack
sudo install -o root -g wheel -m 0755 weistack /usr/local/libexec/weistack/weistack
```

[`service.sh`](service.sh) defines five short shell functions that the
rest of the guide uses. Load it now, and in every new terminal:

```bash
. ./service.sh
```

| Function | What it runs |
| --- | --- |
| `ws ...` | an operator command: `sudo weistack ... -service` |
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

Add `-print` after `install` to see every file and command first, without
changing anything.

Restart it once. v0.7.0 cannot confirm its own separation, which step 5
checks, until its second start
([#350](https://github.com/victor-akande/weistack/issues/350)):

```bash
sudo systemctl restart weistack                               # Linux
sudo launchctl kickstart -k system/com.weistack.weistack      # macOS
```

The two `1m` flags make Config write its files each minute, so that steps
7 and 8 have some to show. The defaults are Huawei Cloud's: changes every
six hours, a snapshot once a day. Leave the flags out of a real
installation.

## 2. Set up your shell

Your shell acts as the operator. It takes the administrator's keys from
the service into variables; they are never written to a file:

```bash
eval "$(ws credentials)"
ws ca -lan > state/ca.pem
export PROJECT="$(ws admin GET services | jq -r .project_id)"
export ACCOUNT="$(ws admin GET services | jq -r .account_id)"
export WEISTACK=https://192.168.1.20:8781      # this machine's address, port 8781
export WEISTACK_CA="$PWD/state/ca.pem"
```

Your machine's address is the first one `hostname -I` prints on Linux, or
`ipconfig getifaddr en0` on macOS. `https://127.0.0.1:8781` works too.

[`cloud.py`](cloud.py) sends one signed request, as an SDK does. Ask for
the VPCs:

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

## 3. Turn the recorder on

[Config](../../docs/services/rms.md) (Huawei also calls it RMS) keeps the
history of the [resource types it supports](../../docs/inventory.md) once
its recorder is on. The recorder needs
somewhere to write. Make a bucket for its files:

```bash
./cloud.py PUT obs /staging-record
```

A topic for its notifications:

```bash
./cloud.py POST smn '/v2/{project}/notifications/topics' '{"name": "staging-changes"}'
```

And an agency, which lets the Config service write to both:

```bash
./cloud.py POST iam /v3.0/OS-AGENCY/agencies \
  '{"agency": {"name": "rms_tracker_agency", "domain_id": "{account}", "trust_domain_name": "op_svc_rms"}}'
```

Each of the last two prints what it made. Now turn the recorder on, for
every type Config supports ([`recorder.json`](recorder.json)):

```bash
./cloud.py PUT rms '/v1/resource-manager/domains/{account}/tracker-config' @recorder.json
./cloud.py GET rms '/v1/resource-manager/domains/{account}/tracker-config' | jq -c .selector
```

```json
{"all_supported":true,"resource_types":[]}
```

## 4. Start the alert

[`alert.py`](alert.py) is a small webhook. SMN calls it with the changes
Config records, and it raises an alert when a security group lets everyone
in. It holds no keys: it checks SMN's signature on each message, and
ignores a message without a good one.

Open a **second terminal**, and leave this running in it:

```bash
cd ~/weistack/examples/agents-on-the-record
export WEISTACK=https://192.168.1.20:8781      # as in step 2
export WEISTACK_CA="$PWD/state/ca.pem"
./alert.py -log state/alerts.jsonl
```

```text
waiting for SMN on http://127.0.0.1:9000/
```

In the **first terminal**, subscribe it to the topic:

```bash
./cloud.py POST smn '/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:{project}:staging-changes/subscriptions' \
  '{"protocol": "http", "endpoint": "http://127.0.0.1:9000/"}'
```

SMN sends a confirmation link and `alert.py` opens it. The second terminal
says:

```text
subscription confirmed
```

## 5. Give each agent its own user and identity

**(root)** Make the two OS users. They have no password, no extra groups
and no `sudo`:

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

It exits 0 only at that level, so a script can refuse to start an agent
without it. [Isolation](../../docs/isolation.md) lists each check and what
it cannot prove. You can also try it by hand:

```bash
as_agent builder cat /var/lib/weistack/tls/admin-credentials.json     # Linux
as_agent builder cat "/Library/Application Support/WeiStack/tls/admin-credentials.json"     # macOS
```

```text
cat: /var/lib/weistack/tls/admin-credentials.json: Permission denied
```

**If a command of this step fails**, it removes what it had made itself, or
prints what is left and the command that removes it. Fix the cause and run
that command again. To start the step over, or to give up on it, run this;
it works from any half-finished state, as often as you like:

```bash
remove_agents
```

## 6. The agents work, and one makes a mistake

The builder's job is a network, a firewall and a web server:

```bash
agent builder build
```

```text
ok      create VPC staging
ok      create subnet staging-web
ok      create security group staging-web: 443 from 10.0.0.0/8
ok      create server staging-web-1
```

Then somebody asks it to let a contractor in over SSH. It takes the
shortest way:

```bash
agent builder open-ssh
```

```text
ok      allow port 22 to staging-web from 0.0.0.0/0
```

Its policy allows firewall rules, so nothing stopped it. A second or two
later, the second terminal says:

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

## 7. Find out what happened

[`investigate.py`](investigate.py) asks Config and the audit log the three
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

## 8. Fix it

Delete the rule, by the ID the alert recorded:

```bash
RULE=$(jq -rs 'map(select(.alert == "ALERT"))[-1].rule_id' state/alerts.jsonl)
./cloud.py DELETE vpc "/v3/{project}/vpc/security-group-rules/$RULE"
```

The second terminal says:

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
["2026-12-23T19:53:57.133Z","CREATE","staging-web"]
["2026-12-23T19:53:57.133Z","CREATE","default"]
["2026-12-23T19:54:56.529Z","UPDATE","staging-web"]
["2026-12-23T19:58:12.301Z","UPDATE","staging-web"]
```

(`default` is the security group every project has.)

Last, check that nobody has edited the audit log itself:

```bash
ws audit verify
```

```text
audit log intact: 212 events (1 to 212) in 1 segments, 0 checkpoints, in /var/lib/weistack/data/audit
```

## 9. Clean up

Stop `alert.py` in the second terminal with Ctrl+C. Then remove the agents:
this revokes them, which ends their sessions at once, and **(root)**
deletes their OS users with their homes:

```bash
remove_agents
```

**(root)** Remove WeiStack with all its data and its own user. **This
deletes everything in this WeiStack:**

```bash
sudo "$WEISTACK_BIN" service uninstall -purge -yes
```

**(root)** Remove the program: `sudo rm /usr/local/bin/weistack` on Linux,
`sudo rm -r /usr/local/libexec/weistack` on macOS.

Remove the files here and the keys in your shell:

```bash
rm -rf state weistack weistack_*.tar.gz
unset HW_ACCESS_KEY HW_SECRET_KEY HUAWEICLOUD_SDK_AK HUAWEICLOUD_SDK_SK
```

No key is left on the disk: the administrator's keys were only in the
service's directory and your shell, and each agent's key only in its
user's home.

## Upgrade a v0.6 service

If you already run WeiStack v0.6 as the [web-app guide](../web-app/README.md)
set it up, it becomes a v0.7 service in two commands, and keeps its data,
project and administrator's keys. This part is for Linux only: v0.6 had no
service on macOS.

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

Do [Before you start](#before-you-start), and download and check the
release as in step 1, but do not install it. Then:

1. Instead of installing the service, start WeiStack in a terminal of its
   own, and leave it running:

   ```bash
   cd ~/weistack/examples/agents-on-the-record
   ./weistack -persist -data-dir state/data -tls-dir state/tls -iam=enforce -lan \
     -config-notification-interval 1m -config-snapshot-interval 1m
   ```

2. In the other terminals, load [`dev.sh`](dev.sh) instead of `service.sh`.
   It defines the same functions:

   ```bash
   export WEISTACK_BIN="$PWD/weistack"
   . ./dev.sh
   ```

3. Follow steps 2 to 8, with these differences:
   - in step 5, skip `users.sh`. `doctor` now says what is missing, and
     exits 1, as it should:

     ```bash
     as_agent builder "$WEISTACK_BIN" doctor -require separated
     ```

     ```text
     level: Checked
     ```

   - in step 8, `ws audit verify` becomes
     `./weistack audit verify -data-dir state/data`.
4. To clean up, stop `alert.py` and WeiStack with Ctrl+C, then run the last
   two commands of step 9. `state/` held everything, keys included.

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
| `doctor` says `Checked`, and every line says `pass` | the service has not been restarted since it was installed | restart it (step 1) |
| `doctor` takes minutes | it reads the program directories, and the disk is slow or busy | let it finish |
| No alert | `alert.py` started after the subscription was made, so it missed the confirmation | delete the subscription and add it again (step 4) |
| `403 SMN.0069` when subscribing | the webhook is on a public address | allow it with `-smn-allow`: see [SMN](../../docs/services/smn.md#allowed-endpoints) |
| An agent gets `403` on everything | the breaker suspended it after 20 denials in 5 minutes | `ws agent list`, then `ws agent resume NAME` |
| `new_agent` says the agent exists, or already has a key | it was made before | `remove_agents`, then step 5 again |
| `investigate.py` shows only `CREATE` | the two tasks of step 6 ran within a second, and Config records such changes as one | remove the rule (step 8) and run `open-ssh` again |
| No change file in the bucket | the interval has not passed, or nothing has been captured since | wait a minute, then `ws admin POST config/capture` |
| `uninstall -purge` stops and lists paths | it could not look there, for example on a network disk | check that nothing there belongs to `weistack`, then add `-purge-unread-ok` |
