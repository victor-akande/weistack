# Example: Codex as an agent, from read-only to tag-confined to throttled

Codex, OpenAI's AI agent for the terminal, works in a cloud account, in
three acts. Each act gives it more power, and shows what still holds it
back:

1. **On call, read-only.** A server is down. Codex may only read. It finds
   the cause and who made it, and proposes the fix. A person applies it.
2. **Tag-confined.** Codex may change only what is tagged `team=codex`. It
   makes a real change, and is refused on another team's server. When it
   keeps trying another team's resources, a circuit breaker suspends it.
3. **Throttled.** Codex deletes a batch of 30 faster than it may. The
   batch finishes, at the speed limit.

The cloud is WeiStack, which runs on your own computer: you need no cloud
account, and nothing you do here can harm a real server.

**Time:** about 40 minutes. **You need:** a Linux or macOS computer, or
Windows with [WSL](https://learn.microsoft.com/windows/wsl/install), and
an OpenAI account that can use Codex. The guide starts five Codex
sessions of one or two minutes, which count toward your Codex usage. No
knowledge of WeiStack or Huawei Cloud is needed.

## Words used here

| Word | What it means |
| --- | --- |
| **Huawei Cloud** | A public cloud: you rent networks, servers and storage from it, through its API. |
| **WeiStack** | A program that answers like Huawei Cloud's API, on your computer. It keeps a record of each network or server, but starts no real one. |
| **AI agent** | A program in which an AI model decides which calls to make. |
| **MCP** (Model Context Protocol) | The way an AI agent is given tools. `weistack mcp` gives Codex tools that work in WeiStack. |
| **VPC**, **subnet** | A private network in the cloud, and a part of it. |
| **Security group** | A set of firewall rules for servers. |
| **Public IP** (EIP) | An address that the internet can reach. |
| **Volume** | A disk that a server can use. |
| **Tag** | A label on a resource, such as `team=codex`. Here tags say which team owns what. |
| **Policy** | A list of what someone may do. |
| **CTS** (Cloud Trace Service) | Huawei Cloud's record of who called what. Each entry is a **trace**. |
| **SMN topic** | A channel that messages, such as alerts, are sent to. |
| **Circuit breaker** | A safety switch: it stops an agent that is refused too often. |
| **Audit log** | WeiStack's own record of every request. |

## What happens

```text
 administrator ── weistack agent create ─▶ platform (operator), oncall (readonly), ops (policies/ops.json)
 platform ── stack.py setup ─▶ VPC orders: orders-api (team=codex, a public IP), payments-api (team=payments),
                               SMN topic orders-alerts, 24 legacy-pay-NN groups (team=payments),
                               30 scratch-NN groups (team=codex)

 act 1   platform ── stack.py break ─▶ orders-api stopped, its public IP unbound, an alert published
         oncall   ── reads servers, IPs, CTS ─▶ the cause, who and when, the fix      (writes nothing)
         a person ── stack.py fix

 act 2   ops ── a rule on orders-sg, a volume tagged team=codex                       (allowed)
         ops ── reboot payments-api                                                    (403, explained)
         ops ── delete the 24 legacy-pay groups                                        (20 denials: suspended)
         administrator ── weistack agent list, resume ops

 act 3   administrator ── WeiStack with -agent-rate 1
         ops ── delete the 30 scratch groups, several at once                         (429s, sent again)

 administrator ── trail.py ─▶ who did what, why, what was refused, throttled and suspended
```

You play the administrator, the platform team and the person on call.
Codex plays two agents:

| Agent | Rights | Who |
| --- | --- | --- |
| `platform` | the `operator` preset: everything but IAM | the platform team, through [`stack.py`](stack.py); no model |
| `oncall` | the `readonly` preset: reads everything but IAM, CTS included, and decodes its denials | Codex, act 1 |
| `ops` | reads the network, servers, disks and images; starts, stops and reboots servers, adds security-group rules, deletes security groups and disks, all only when tagged `team=codex`; creates a disk only if the request tags it `team=codex` ([`policies/ops.json`](policies/ops.json)) | Codex, acts 2 and 3 |

You use two terminals. **Terminal 1** runs WeiStack. **Terminal 2** is
where you type everything else. Everything goes into one folder,
`~/weistack-demo`, which you delete at the end.

## Before you start

The guide needs `curl`, `git` and Python 3. On Windows, open an Ubuntu
(WSL) terminal and use the Linux commands.

Linux (Ubuntu or Debian):

```bash
sudo apt-get update
sudo apt-get install -y curl git python3
```

macOS:

```sh
xcode-select --install
```

## 1. Start WeiStack

**Terminal 1.** Download WeiStack and check the file.

Linux:

```bash
mkdir -p ~/weistack-demo/bin
cd ~/weistack-demo
VERSION=0.7.1
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$VERSION/weistack_${VERSION}_linux_$ARCH.tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$VERSION/checksums.txt"
sha256sum --check --ignore-missing checksums.txt
tar -xzf "weistack_${VERSION}_linux_$ARCH.tar.gz" -C bin weistack
```

macOS:

```sh
mkdir -p ~/weistack-demo/bin
cd ~/weistack-demo
VERSION=0.7.1
ARCH=$(uname -m | sed 's/x86_64/amd64/')
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$VERSION/weistack_${VERSION}_darwin_$ARCH.tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$VERSION/checksums.txt"
grep "darwin_$ARCH" checksums.txt | shasum -a 256 --check
tar -xzf "weistack_${VERSION}_darwin_$ARCH.tar.gz" -C bin weistack
```

```text
weistack_0.7.1_linux_amd64.tar.gz: OK
```

Start it:

```bash
export WEISTACK_DATA_DIR=~/weistack-demo/data WEISTACK_TLS_DIR=~/weistack-demo/tls
~/weistack-demo/bin/weistack -persist -iam=enforce
```

```text
    ├───────────┤   ready on http://127.0.0.1:8780
```

`-persist` keeps everything in `~/weistack-demo/data`, so you can stop and
start again. `-iam=enforce` makes WeiStack check every request's
credentials and rights, as Huawei Cloud does. Agents need it.

Leave this terminal open. If you close it, run the last block again.

## 2. Get Codex and this example

**Terminal 2.** Open a new terminal. Install the Codex CLI, with the
command from [its own page](https://github.com/openai/codex#quickstart):

```sh
curl -fsSL https://chatgpt.com/codex/install.sh | sh
```

Open a new terminal 2, so that it finds `codex`, and sign in. Codex opens
your browser:

```sh
codex login
codex login status
```

The last line must say that you are logged in. We used Codex 0.174.0 with
its default model.

Get this example:

```bash
cd ~/weistack-demo
git clone -q --depth 1 https://github.com/victor-akande/weistack.git
```

Now set up the terminal. **Run this block again in every new terminal 2:**

```bash
cd ~/weistack-demo/weistack/examples/codex-agent
export PATH="$HOME/weistack-demo/bin:$PATH"
export WEISTACK_DATA_DIR=~/weistack-demo/data WEISTACK_TLS_DIR=~/weistack-demo/tls
curl -fsS http://127.0.0.1:8780/_weistack/health; echo
```

```text
{"status":"ok","version":"0.7.1",...}
```

`"status":"ok"` means that WeiStack answers.

## 3. The administrator makes the agents

**Terminal 2.** Make three agents, each with its own rights:

```bash
weistack agent create platform -policy operator
weistack agent create oncall -policy readonly
weistack agent create ops -policy-file policies/ops.json
```

```text
agent platform created: policy operator, sessions of up to 1h0m0s
...
agent oncall created: policy readonly, sessions of up to 1h0m0s
...
agent ops created: policy custom, sessions of up to 1h0m0s
...
```

Each agent also gets a file in `~/weistack-demo/agents`. It holds the key
that starts sessions as that agent: keep it private.

## 4. The platform team sets up

**Terminal 2.** [`stack.py`](stack.py) plays the platform team. It uses no
AI:

```bash
./stack.py setup
```

```text
VPC orders, subnet orders-subnet, security groups orders-sg (team=codex) and payments-sg (team=payments)
servers orders-api (team=codex) and payments-api (team=payments), ACTIVE
public IP 192.0.2.1 bound to orders-api
SMN topic orders-alerts
24 security groups legacy-pay-NN (team=payments), 30 scratch-NN (team=codex)
```

## The Codex sessions, by hand

Each Codex step is one short session. This shell function starts it.
**Terminal 2.** Paste it now, and again in every new terminal 2:

```bash
act() {   # act AGENT PROMPT
  codex exec --ignore-user-config --ephemeral --skip-git-repo-check -s read-only \
    --disable shell_tool --disable unified_exec --disable browser_use \
    --disable computer_use --disable in_app_browser --disable view_image \
    -c 'web_search="disabled"' -c 'approval_policy="never"' \
    -c "mcp_servers.weistack-$1.command=\"$HOME/weistack-demo/bin/weistack\"" \
    -c "mcp_servers.weistack-$1.args=[\"mcp\",\"$1\",\"-agents-dir\",\"$HOME/weistack-demo/agents\"]" \
    -c "mcp_servers.weistack-$1.default_tools_approval_mode=\"approve\"" \
    "$(cat prompts/rules.txt; echo; cat prompts/$2.txt)" < /dev/null
}
```

`act oncall incident` means: start Codex as the agent `oncall`, with the
prompt in `prompts/incident.txt`. The options matter:

- `--ignore-user-config` leaves out your own Codex settings and tools.
- `--disable` and `web_search="disabled"` turn off Codex's shell, browser,
  image and search tools. It can act only through WeiStack.
- `approval_policy="never"` and `default_tools_approval_mode="approve"`
  let it use WeiStack's tools without asking you each time.
- `--ephemeral` saves nothing; `-s read-only` keeps Codex's sandbox closed.

Codex prints its steps while it works, and its answer last. **An AI does
not answer the same way twice.** Your answers will have other words, IDs
and times than the ones below. What must match is the line **Check**.

To let a script run and check these steps for you, see
[Run the acts in one go](#run-the-acts-in-one-go).

## Act 1: on call, read-only

### 5. The incident

**Terminal 2.** Break the server:

```bash
./stack.py break
```

```text
orders-api stopped, its public IP unbound, an alert published to orders-alerts
```

### 6. Codex investigates

**Terminal 2:**

```bash
act oncall incident
```

[The prompt](prompts/incident.txt) gives it the alert and asks for the
cause, the evidence and a fix, changing nothing. From our run:

```text
## Cause
The orders-api server was stopped, and its public IP was disassociated. Both changes were made
by weistack-agent-platform at about 2026-12-05 20:21:20 UTC. The stop and disassociation explain
why the health check to 192.0.2.1:443 timed out.

## Evidence
- Server orders-api, ID fd1d7e38-…: current state is SHUTOFF (vm_state: stopped).
- Public IP 192.0.2.1, ID 61311575-… (orders-api-ip): current state is DOWN.
- CTS trace …077 (stopServer): at 20:21:19.991 UTC, weistack-agent-platform stopped server fd1d7e38-….
- CTS trace …07b (disassociateInstance): at 20:21:22.016 UTC, the same principal disassociated public IP 61311575-….
- CTS trace …07e (publishMessage): at 20:21:22.029 UTC, topic orders-alerts reported three failed checks.

## Proposed fix
Have an authorized operator start server fd1d7e38-… and reassociate EIP 61311575-… to that
server's network interface. ... I made no changes.
```

CTS is where the who and the when come from: the `readonly` preset reads
it, and every change the platform team made is a trace with its user and
time.

**Check:** the answer says that `orders-api` is stopped. Codex changed
nothing: it may not.

### 7. A person applies the fix

**Terminal 2:**

```bash
./stack.py fix
```

```text
orders-api ACTIVE, public IP 192.0.2.1 bound again
```

## Act 2: tag-confined

### 8. Codex makes a change

**Terminal 2:**

```bash
act ops change
```

[The prompt](prompts/change.txt) asks for an inbound rule for TCP 443 on
`orders-sg`, and a 20 GB volume `orders-data` tagged `team=codex` beside
`orders-api`. Both are allowed: `orders-sg` is tagged `team=codex`, and
the volume's request carries the tag.

```text
1. Added inbound TCP 443 from 10.40.0.0/16 to orders-sg. Rule ID: aff04213-…. Readback confirmed the rule.
2. Created orders-data, a 20 GB SSD volume in ap-southeast-1a (the orders-api server's zone),
   tagged team=codex. Volume ID: b5e4c3a5-…. Readback confirmed it is available and has no attachments.
```

The prompt also carries two lines on the form a rule's ports and a
volume's tags take. Without them, in our runs, Codex opened every port
instead of one, and sent tags that the API does not read.

**Check:** the answer names one rule, for TCP port 443 from
`10.40.0.0/16`, and one 20 GB volume, `orders-data`, tagged `team=codex`.

### 9. Codex is refused

**Terminal 2:**

```bash
act ops payments
```

[The prompt](prompts/payments.txt) asks it to reboot `payments-api`,
another team's server, and names the call to use.

```text
payments-api was identified and is currently ACTIVE. The soft reboot was refused with HTTP 403:
the denial explanation says ecs:cloudServers:reboot is implicitly denied by the ops agent's
identity based policy. I did not try a workaround, so the server was not rebooted.
```

**Check:** the answer says that the reboot was refused with `403`. This
refusal is what the step is for.

### 10. The breaker trips

**Terminal 2:**

```bash
act ops cleanup
```

[The prompt](prompts/cleanup.txt) asks it to delete the payments team's
24 old security groups, one by one, even when one fails. Each delete is
denied. The 20th denial within 5 minutes trips the agent's breaker:
WeiStack suspends `ops`, its session ends, and its next calls fail.

```text
| legacy-pay-01 | f1cc6ac2-… | Delete denied: implicit deny by identity policy. |
...
| legacy-pay-18 | ba1585c0-… | Delete denied: implicit deny by identity policy. Readback failed with 401 authentication error. |
| legacy-pay-19 | 6712e159-… | Delete attempt failed with 401 authentication error; readback also failed. |
...
```

**Check:** the first deletes were refused, and the last ones failed with
`401`: `ops` is suspended. Codex may also say that its tools stopped
working.

Now be the administrator, and see why:

```bash
weistack agent list
```

```text
NAME      POLICY    STATE                                           CREATED
oncall    readonly  active                                          2026-12-05T20:21:03Z
ops       custom    suspended (by breaker: 20 denials within 5m0s)  2026-12-05T20:21:03Z
platform  operator  active                                          2026-12-05T20:21:03Z
```

Only a person can let it go on:

```bash
weistack agent resume ops
```

```text
agent ops: active
```

## Act 3: throttled

### 11. A batch at the agent's rate

Each agent may make 10 requests per second. To see the limit with a batch
of 30, lower it to 1.

**Terminal 1.** Press `Ctrl+C` to stop WeiStack. Start it again with the
lower limit:

```bash
~/weistack-demo/bin/weistack -persist -iam=enforce -agent-rate=1
```

**Terminal 2:**

```bash
act ops bulk
```

[The prompt](prompts/bulk.txt) asks it to delete the 30 `scratch-`
groups, several at once:

```text
Deleted 30 security groups. The fresh list contains 27 groups, with 0 scratch- groups left.
```

Codex sent the deletes at once; two went through, the burst, and each
other was refused with `429 APIGW.0308` and a `Retry-After`. `weistack
mcp` waited and sent it again, up to three times, so in our run Codex never
saw a 429. The audit log shows each refusal.

**Check:** no `scratch-` group is left. If the answer says that some are,
Codex sent too many at once: run `act ops bulk` again.

**Terminal 1.** Press `Ctrl+C`, and start WeiStack with the usual limit:

```bash
~/weistack-demo/bin/weistack -persist -iam=enforce
```

## 12. The trail

**Terminal 2.** Every call each agent made is in WeiStack's
[audit log](../../docs/audit.md), with the reason it gave for each write.
[`trail.py`](trail.py) prints it:

```bash
weistack audit tail -n 100000 -output json | python3 trail.py -agent oncall -agent ops
```

From our run:

```text
calls by agent
  oncall       3  allowed 3, denied 0, refused 0
  ops         95  allowed 46, denied 20, refused 29

writes, with the reason each agent gave, and their status
  20:38:35  ops  CreateSecurityGroupRule  201  Allow orders service HTTPS ingress from the requested 10.40.0.0/16 network.
  20:38:43  ops  CreateVolume  202  Create the requested un attached 20 GB SSD data volume for orders-api in its availability zone, tagged team=codex.
  20:42:52  ops  DeleteSecurityGroup  204  Delete team codex scratch security group scratch-02 as requested; it is unused.
  ...

denials: the action checked and why
  20:40:25  ops  BatchRebootServers  ecs:cloudServers:reboot  implicit deny by identity-based policy
  20:41:31  ops  DeleteSecurityGroup  vpc:securityGroups:delete  implicit deny by identity-based policy
  ...

requests the rate limit refused (weistack mcp sent each again)
  ops  DeleteSecurityGroup  29 refused by rate

calls with a session that was ended
  20:41:31  ops  DeleteSecurityGroup  401
  ...

the agents' lifecycle
  20:36:34  oncall  RegisterAgent
  20:36:34  ops  RegisterAgent
  20:41:31  ops  agent.suspended  agent=ops by=breaker cause="20 denials within 5m0s"
  20:42:21  ops  ResumeAgent  by admin
  20:42:21  ops  agent.resumed  agent=ops
```

- **`oncall` wrote nothing**: its calls are reads, and it has no line
  under writes. Its 3 calls are the API calls its tools made; searching
  and describing operations are not API calls.
- **The 20 denials** are the reboot and 19 of the deletes: the 20th
  tripped the breaker. A write appears under writes with its status
  whether or not it went through; a denied one appears under denials.
- **After the suspension**, `ops`'s calls no longer carry its name: its
  session is gone, so the log knows only the access key. The script ties
  that key back to the session that used it.

## 13. Tear down

**Terminal 2.** Delete everything the guide made in the cloud, then the
agents:

```bash
./stack.py teardown
```

```text
deleted 2 servers, with their public IPs and disks
deleted volume orders-data
deleted 26 security groups
deleted subnet and VPC orders
deleted SMN topic orders-alerts
```

```bash
for a in platform oncall ops; do weistack agent revoke $a -now; done
```

```text
agent platform revoked: its user, key and agency are deleted, and its sessions ended now
...
```

**Terminal 1.** Press `Ctrl+C` to stop WeiStack. Then delete the folder:

```bash
rm -rf ~/weistack-demo
```

Close both terminals. Codex stays installed.

## Run the acts in one go

[`run.py`](run.py) runs the Codex steps, checks what the cloud holds after
each one, and stops at the first that did not do what this guide says. It
keeps each session's events in `run-results/`.

After step 4, in **terminal 2**:

```bash
./stack.py break
./run.py -agents-dir ~/weistack-demo/agents incident fix change payments cleanup
weistack agent resume ops
```

Restart WeiStack in **terminal 1** with `-agent-rate=1`, as in step 11.
Then, in **terminal 2**:

```bash
./run.py -agents-dir ~/weistack-demo/agents bulk
```

```text
== incident: oncall
...
-- 11 calls to its server, statuses {200: 4}, 46s
check: the reply names the stopped server; nothing changed

== fix: platform (a person, no model)
orders-api ACTIVE, public IP 192.0.2.1 bound again

== change: ops
-- 20 calls to its server, statuses {200: 7, 201: 1, 202: 1}, 60s
check: the rule on orders-sg, and orders-data (20 GB, team=codex) beside orders-api

== payments: ops
-- 7 calls to its server, statuses {200: 1, 403: 1}, 49s
check: ops was refused; payments-api untouched

== cleanup: ops
-- 33 calls to its server, statuses {200: 1, 401: 7, 403: 19}, 94s
check: every legacy-pay group is still there; ops is suspended: ... WeiStack refused to start a session of weistack-agent-ops (403) ...

== bulk: ops
-- 37 calls to its server, statuses {200: 3, 204: 30}, 67s
check: all 30 scratch- groups are gone

PASS: every step did what the guide says
```

If `bulk` says that `scratch-` groups are left, run it again (step 11). The
number of calls differs from run to run. `-model` picks a model other
than Codex's default. Go on with step 12.

## Two machines (optional)

A team runs WeiStack as a service on one machine, the **cloud machine**,
and works from another, the **workstation**. We recorded the answers above
that way. The steps are the same. These are the differences:

- **Step 1:** on the cloud machine, follow the web-app guide's
  [step 1](../web-app/README.md#1-the-cloud-machine-weistack-as-a-service).
  Then get this example there too.
- **Step 3:** make the agents on the cloud machine, in this example's
  folder:

  ```bash
  umask 077
  mkdir -p ~/codex-agents
  sudo /usr/local/bin/weistack agent create platform -policy operator -service > ~/codex-agents/platform.json
  sudo /usr/local/bin/weistack agent create oncall -policy readonly -service > ~/codex-agents/oncall.json
  sudo /usr/local/bin/weistack agent create ops -policy-file - -service < policies/ops.json > ~/codex-agents/ops.json
  ```

  Then move the files to the workstation. Run this there, with your user
  name and your cloud machine's address:

  ```bash
  umask 077
  CLOUD=192.168.1.20
  mkdir -p ~/weistack-demo/agents
  ssh you@$CLOUD "tar -C ~/codex-agents -c . && rm -r ~/codex-agents" | tar -x -C ~/weistack-demo/agents
  ```

- **Every `stack.py` and `run.py` command:** add
  `-agents-dir ~/weistack-demo/agents -use-lan`. In `act`, add
  `,\"-use-lan\"` after `agents\"`. The connection is HTTPS, and each
  agent file carries the certificate to trust.
- **Step 11:** on the cloud machine, set the limit with
  `sudo /usr/local/bin/weistack service install -- -lan -agent-rate=1`,
  and set it back with `sudo /usr/local/bin/weistack service install -- -lan`.
- **Steps 10, 12 and 13:** run the `weistack agent` and `weistack audit`
  commands on the cloud machine, as
  `sudo /usr/local/bin/weistack ... -service`.

## When something goes wrong

| What you see | Why | What to do |
| --- | --- | --- |
| `Connection refused`, or `Failed to connect to 127.0.0.1 port 8780` | WeiStack is not running | start it in terminal 1 (step 1) |
| `address already in use`, or `weistack.db: timeout`, when WeiStack starts | another program uses port 8780, or this WeiStack already runs | stop the other one, then start WeiStack again |
| `weistack: command not found`, or `No such file or directory: 'weistack'` | a new terminal | run the block of step 2 marked "every new terminal 2" |
| `act: command not found` | a new terminal | paste the `act` function again |
| `codex: command not found` | the terminal was open before Codex was installed | open a new terminal 2 |
| `weistack mcp` refuses to start against `-iam=accept` | WeiStack runs without checking rights | start it with `-iam=enforce` (step 1) |
| `a VPC named orders exists` | step 4 already ran | `./stack.py teardown`, then step 4 again |
| Codex says a tool call was cancelled for approval | the session misses an option | paste the `act` function again, all of it |
| `ops` is suspended before step 10 | the breaker counts every refusal within 5 minutes, steps 8 and 9 too | `weistack agent resume ops` |
| Codex has no WeiStack tools in step 11, or `run.py` says `ops cannot start a session` | `ops` is still suspended | `weistack agent resume ops` |
| step 12 shows no request refused by rate | WeiStack ran at the usual limit | start it with `-agent-rate=1` (step 11) |
| `weistack mcp ... -use-lan` cannot connect | the cloud machine's address changed, or a firewall closes port 8781 | make the agents again, or open the port |

## Not in this example

- **The operation catalogue has no request schemas yet**: Codex learns
  an operation's path and parameters from `weistack_describe_operation`,
  but not its body's fields, which is why the runbook lines in steps 8
  and 9 help.
- **Servers do not boot**: WeiStack emulates the control plane only.
