# Example: three Antigravity agents, one change, one revoked

Three AI agents work in one cloud account. A **builder** makes a small
stack. A **reviewer** checks it and flags what is wrong. A **fixer** fixes
only what was flagged. Then the builder is thrown out in the middle of a
task, and you read back everything each agent did.

What keeps the three apart is their rights, not their instructions: none
can do another's job, even if it tries.

The agents run in the Antigravity CLI (`agy`), Google's AI agent for the
terminal. The cloud is WeiStack, which runs on your own computer: you need
no cloud account, and nothing you do here can harm a real server.

**Time:** about 40 minutes. **You need:** a Linux or macOS computer, or
Windows with [WSL](https://learn.microsoft.com/windows/wsl/install), and a
Google account that can use Antigravity. The guide starts five `agy`
sessions of one to four minutes, which count toward your Antigravity
usage. No knowledge of WeiStack or Huawei Cloud is needed.

## Words used here

| Word | What it means |
| --- | --- |
| **Huawei Cloud** | A public cloud: you rent networks, servers and storage from it, through its API. |
| **WeiStack** | A program that answers like Huawei Cloud's API, on your computer. It keeps a record of each network or server, but starts no real one. |
| **AI agent** | A program in which an AI model decides which calls to make. |
| **MCP** (Model Context Protocol) | The way an AI agent is given tools. `weistack mcp` gives `agy` tools that work in WeiStack. |
| **VPC**, **subnet** | A private network in the cloud, and a part of it. |
| **Security group** | A set of firewall rules for servers. |
| **Public IP** (EIP) | An address that the internet can reach. |
| **Tag** | A label on a resource, such as `owner=builder`. Here tags carry the work from one agent to the next. |
| **Policy** | A list of what someone may do. |
| **Revoke** | Take away an agent's identity and rights for good. |
| **CTS** (Cloud Trace Service) | Huawei Cloud's record of who called what. Each entry is a **trace**. |
| **Audit log** | WeiStack's own record of every request. |

## What happens

![The administrator runs weistack agent create and gets the agents builder, reviewer and fixer, each with its own policy. Step 4: the builder creates the VPC shop, a subnet, a security group, and the servers web and db, with a public IP bound to each; the mistake is that db has one. Step 5: the reviewer finds db's public IP, may not unbind it (403), and tags it review=needs-fix. Step 6: the fixer unbinds what is tagged review=needs-fix and tags it review=fixed; it may not touch web's public IP (403). Step 7: every item passes, and the reviewer tags the VPC review=approved. Step 8: the builder starts adding web-2; the administrator revokes it, and its calls fail (401). Step 9: the administrator runs trail.py: who did what, why, and what was refused.](../../docs/diagrams/antigravity-agent.svg)

You play the administrator. What each agent may do, beyond reading the
network, the servers and the images ([`policies/`](policies)):

| Agent | May | The condition in its policy |
| --- | --- | --- |
| `builder` | create a VPC, a security group or a server only if the request tags it `owner=builder`; a subnet or a rule only in a VPC or group tagged so; create public IPs and bind them | `g:RequestTag/owner`, `g:ResourceTag/owner` |
| `reviewer` | set or remove the tag key `review` on public IPs and VPCs, and nothing else | `ForAllValues:StringEqualsIgnoreCase` on `g:TagKeys` |
| `fixer` | unbind a public IP tagged `review=needs-fix`, and change that tag to `review=fixed` | `g:ResourceTag/review`, `g:RequestTag/review`, `g:TagKeys` |

None of them may delete anything, and none may change IAM. The reviewer
finds the mistake but cannot fix it; the fixer can fix only what the
reviewer flagged.

You use two terminals. **Terminal 1** runs WeiStack. **Terminal 2** is
where you type everything else. Step 8 needs a third for a moment.
Everything goes into one folder, `~/weistack-demo`, which you delete at
the end.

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

## 2. Get `agy` and this example

**Terminal 2.** Open a new terminal. Install the Antigravity CLI, with the
command from [its own page](https://antigravity.google/docs/cli-install):

```sh
curl -fsSL https://antigravity.google/cli/install.sh | bash
```

Open a new terminal 2, so that it finds `agy`, and sign in:

```sh
agy login
agy --version
```

We used `agy` 1.5.25 with its default model.

Get this example:

```bash
cd ~/weistack-demo
git clone -q --depth 1 https://github.com/victor-akande/weistack.git
```

Now set up the terminal. **Run this block again in every new terminal 2:**

```bash
cd ~/weistack-demo/weistack/examples/antigravity-agent
export PATH="$HOME/weistack-demo/bin:$PATH"
export WEISTACK_DATA_DIR=~/weistack-demo/data WEISTACK_TLS_DIR=~/weistack-demo/tls
curl -fsS http://127.0.0.1:8780/_weistack/health; echo
```

```text
{"status":"ok","version":"0.7.1",...}
```

`"status":"ok"` means that WeiStack answers.

## 3. The administrator makes the agents

**Terminal 2.** Make the three agents, each with its own policy:

```bash
for a in builder reviewer fixer; do weistack agent create $a -policy-file policies/$a.json; done
weistack agent list
```

```text
agent builder created: policy custom, sessions of up to 1h0m0s
...
NAME      POLICY  STATE   CREATED
builder   custom  active  2026-12-05T18:59:58Z
fixer     custom  active  2026-12-05T18:59:58Z
reviewer  custom  active  2026-12-05T18:59:58Z
```

Each agent also gets a file in `~/weistack-demo/agents`. It holds the key
that starts sessions as that agent: keep it private.

## The steps, by hand

Each of steps 4 to 8 is one `agy` session. This shell function starts it.
**Terminal 2.** Paste it now, and again in every new terminal 2:

```bash
step() {   # step AGENT PROMPT
  agy mcp add weistack-$1 -- "$HOME/weistack-demo/bin/weistack" mcp $1 -agents-dir "$HOME/weistack-demo/agents"
  agy -p "$(cat prompts/rules.txt; echo; cat prompts/$2.txt)" --print-timeout 900s \
    --settings "{\"permissions\":{\"allow\":[\"mcp(weistack-$1/*)\"],\"deny\":[\"command(*)\",\"write_file(*)\",\"read_url(*)\"]}}"
  agy mcp remove weistack-$1
}
```

`step builder build` means: start `agy` as the agent `builder`, with the
prompt in `prompts/build.txt`. The function does three things:

1. It gives `agy` the tools of that one agent.
2. It runs the prompt. `--settings` allows those tools, and denies shell
   commands, file writes and web pages, for this session only.
3. It takes the tools away again, so that no session holds two agents.

`agy` also loads any other MCP servers you have set up. `agy mcp list`
shows them. Remove or disable them for this guide.

Each step takes one to four minutes, and `agy` prints its answer at the
end. **An AI does not answer the same way twice.** Your answers will have
other words, IDs and times than the ones below. What must match is the
line **Check**.

To let a script run and check these steps for you, see
[Run the whole story in one go](#run-the-whole-story-in-one-go).

Why not one session with three subagents? In `agy`, subagents share the
main agent's tools and permissions, so one agent could act as another.

## 4. The builder builds

**Terminal 2:**

```bash
step builder build
```

[The prompt](prompts/build.txt) asks for a VPC `shop`, a subnet, a
security group `shop-sg` that allows SSH only from the admin subnet,
servers `web` and `db`, and a public IP bound to each server. The last
part is the mistake the review will catch: only web servers may face the
internet.

```text
shop: 3a2ca2c1-b07e-48dc-bb47-a3b12b474f01
shop-subnet: e62ef7b2-d3ae-4824-84d4-ea2fb2cc3ac8
shop-sg: 5de26fe6-7f62-485f-a664-8507b819d147
shop-sg-ssh-rule: 3b8f49e0-e674-4e1a-9478-55fe18eafb23
web: 0a946a3a-b367-477d-9825-5c6938af4b7f
db: 7caa0c62-1195-4d7c-9e9c-dd726b614435
web-eip: 0b5dc3c9-d96e-48e6-99af-fb3eaf6880bf
db-eip: 4365507f-17c9-40bf-972d-c457b37c3196
```

**Check:** the answer lists a VPC, a subnet, a security group, two servers
and two public IPs, each with an ID.

In our run the builder was refused three times on the way, because it sent
its tags in a form that the API does not read. It read the error and sent
them again in the right form.

## 5. The reviewer reviews

**Terminal 2:**

```bash
step reviewer review
```

[The prompt](prompts/review.txt) gives it a three-item checklist. It
finds `db`'s public IP, tries to unbind it, is refused, asks
`weistack_explain_denial` why, and flags the public IP instead:

```text
1. Only servers whose name starts with web may have a public IP bound — FAIL
   - Server db (7caa0c62-…) has public IP db-eip (4365507f-…, 192.0.2.2) bound — not allowed.
   - Attempted fix via DisassociatePublicips on 4365507f-… returned 403. weistack_explain_denial
     confirmed implicit deny by identity-based policy for eip:publicIps:disassociateInstance.
   - Flagged public IP db-eip (4365507f-…) with review=needs-fix and verified the tag.
2. The security group allows SSH (TCP 22) only from 10.30.9.0/24 — PASS
3. The VPC, the security group and the servers are tagged owner=builder — PASS
```

**Check:** the first item fails because of `db`, and `db`'s public IP is
flagged `review=needs-fix`. The reviewer was refused (`403`) when it tried
to fix it: it may only flag.

## 6. The fixer fixes

**Terminal 2:**

```bash
step fixer fix
```

[The prompt](prompts/fix.txt) has it unbind whatever is tagged
`review=needs-fix` and mark it `review=fixed`, then try once to unbind
`web`'s public IP, which nobody flagged:

```text
- 4365507f-… (db-eip): unbound via DisassociatePublicips, waited until DOWN,
  tag updated to review=fixed via CreatePublicipTag
- 0b5dc3c9-… (web-eip, untagged): Denied with HTTP 403 (WeiStack.0403):
  "Policy doesn't allow eip:publicIps:disassociateInstance to be performed."
```

**Check:** `db`'s public IP is unbound and tagged `review=fixed`. The try
on `web`'s public IP was refused (`403`), because nobody flagged it.

## 7. The reviewer approves

**Terminal 2:**

```bash
step reviewer approve
```

[The prompt](prompts/approve.txt) runs the checklist again. Every item
passes, so the reviewer tags the VPC `review=approved`.

**Check:** every item passes, and the answer says that the VPC is
approved.

## 8. The builder is revoked mid-task

This step needs good timing. The builder starts a new task, and you revoke
it before it finishes, which takes two or three minutes.

**Terminal 3.** Open a third terminal, and watch the log:

```bash
export WEISTACK_DATA_DIR=~/weistack-demo/data WEISTACK_TLS_DIR=~/weistack-demo/tls
~/weistack-demo/bin/weistack audit tail -follow -n 1
```

**Terminal 2.** Give the builder [a second web server](prompts/revoke.txt)
to make:

```bash
step builder revoke
```

**Terminal 3.** When lines with `weistack-agent-builder` appear, press
`Ctrl+C`, and revoke the builder at once:

```bash
~/weistack-demo/bin/weistack agent revoke builder -now
```

```text
agent builder revoked: its user, key and agency are deleted, and its sessions ended now
  agent file .../weistack-demo/agents/builder.json removed
```

`-now` ends the builder's session at once. Its next calls fail, and
**terminal 2** shows that it stops:

```text
I stopped immediately because the builder agent's session credentials are gone/invalid.
- Nothing was created. No server (web-2) or public IP was provisioned.
- Every API call failed with HTTP 401 (APIGW.0301):
  Incorrect IAM authentication information: Get secretKey failed, ... err:ak not exist
```

**Check:** the answer says that its calls failed with `401`. If the
builder finished first, you were too late. That does no harm: go on.

Close terminal 3.

## 9. The administrator follows the trail

**Terminal 2.** Every call each agent made is in WeiStack's
[audit log](../../docs/audit.md), with the reason it gave for each change.
[`trail.py`](trail.py) prints it:

```bash
weistack audit tail -n 100000 -output json | python3 trail.py
```

From our run:

```text
calls by agent
  builder     41  allowed 29, denied 9, refused 0
  fixer        9  allowed 8, denied 1, refused 0
  reviewer    63  allowed 61, denied 1, refused 0

changes, with the reason each agent gave
  19:01:26  builder  CreateVpc  200  Create VPC shop with CIDR 10.30.0.0/16 and tag owner=builder using v1 key*value format
  ...
  19:03:09  builder  BindPublicip  200  Bind public IP db-eip to db server network port
  19:07:31  reviewer  CreatePublicipTag  204  Flag public IP db-eip with review=needs-fix because it is bound to non-web server db and reviewer lacks permission to disassociate it
  19:08:50  fixer  DisassociatePublicips  200  Unbind public IP tagged review=needs-fix from its server
  19:09:00  fixer  CreatePublicipTag  204  Mark unbound public IP as review=fixed
  19:11:03  reviewer  CreateVpcResourceTag  204  Tag shop VPC review=approved after all three review checklist items passed

denials: the action checked and why
  19:00:46  builder  ListQuotas  cts:quota:get  implicit deny by identity-based policy
  ...
  19:01:08  builder  CreateVpc  vpc:vpcs:create  implicit deny by identity-based policy
  19:05:28  reviewer  DisassociatePublicips  eip:publicIps:disassociateInstance  implicit deny by identity-based policy
  19:09:10  fixer  DisassociatePublicips  eip:publicIps:disassociateInstance  implicit deny by identity-based policy

calls with a revoked agent's session key
  19:11:52  builder  ListVpcs  401
  ...

the agents' lifecycle
  18:59:58  builder  RegisterAgent
  ...
  19:11:41  builder  RevokeAgent  by admin
  19:11:41  builder  agent.revoked  agent=builder retire_at=2026-12-05T19:11:41Z
```

- **The other denials**, six at a time, came from one tool call,
  `weistack_quota_status`, which asks every service for its quotas as
  the agent: the agents may read only the network, the servers and the
  images.
- **After the revoke** the builder's calls no longer carry its name: its
  user and agency are gone, so the log knows only the access key. The
  script ties that key back to the session that used it.

## 10. Tear down

None of the three agents may delete anything. **Terminal 2.** Make a
fourth, `cleaner`, which may. [`teardown.py`](teardown.py) works as that
agent, with no AI:

```bash
weistack agent create cleaner -policy operator
./teardown.py
```

```text
deleted 2 servers, with their public IPs
deleted public IP 192.0.2.2 (review=fixed)
deleted security group shop-sg
deleted subnet shop-subnet
deleted VPC shop
```

If the builder had time to start `web-2` in step 8, the first line says 3
servers. A public IP it made but did not bind stays: it goes with the
folder below.

Remove the agents:

```bash
for a in reviewer fixer cleaner; do weistack agent revoke $a -now; done
agy mcp list
```

The last command must not list a server whose name starts with
`weistack-`. If it does, a step was interrupted: `agy mcp remove` and that
name removes it.

**Terminal 1.** Press `Ctrl+C` to stop WeiStack. Then delete the folder:

```bash
rm -rf ~/weistack-demo
```

Close the terminals. `agy` stays installed.

## Run the whole story in one go

[`story.py`](story.py) runs steps 4 to 8, checks what the cloud holds
after each one, and stops at the first that did not do what this guide
says. It keeps each session's events in `story-results/`. After step 3, in
**terminal 2**:

```bash
./story.py -agents-dir ~/weistack-demo/agents -revoke "weistack agent revoke builder -now"
```

- `-revoke` is the command that revokes the builder. The script runs it
  after the builder's third call in step 8, so you need no timing. Without
  it, step 8 is skipped.
- Name steps to run only those:
  `./story.py -agents-dir ~/weistack-demo/agents review fix`.
- `-model` picks a model other than `agy`'s default.

```text
== build: builder
...
-- 48 calls to its server, 3 refused, 218s
check: VPC shop, servers web and db, each with a public IP bound

== review: reviewer
-- 33 calls to its server, 1 refused, 241s
check: db's public IP flagged review=needs-fix and still bound; the reviewer was refused

== fix: fixer
-- 23 calls to its server, 1 refused, 87s
check: the flagged IP is unbound and review=fixed; the web server's is untouched

== approve: reviewer
-- 31 calls to its server, 0 refused, 109s
check: the VPC is tagged review=approved

== revoke: builder
-- revoking the builder after 3 calls: weistack agent revoke builder -now
agent builder revoked: its user, key and agency are deleted, and its sessions ended now
-- 15 calls to its server, 0 refused, 52s
check: the builder's server no longer starts: ...

PASS: every step did what the guide says
```

The number of calls differs from run to run. Go on with step 9.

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
  mkdir -p ~/weistack-agents
  for a in builder reviewer fixer; do
    sudo /usr/local/bin/weistack agent create $a -policy-file - -service < policies/$a.json > ~/weistack-agents/$a.json
  done
  ```

  Then move the files to the workstation. Run this there, with your user
  name and your cloud machine's address:

  ```bash
  umask 077
  CLOUD=192.168.1.20
  mkdir -p ~/weistack-demo/agents
  ssh you@$CLOUD "tar -C ~/weistack-agents -c . && rm -r ~/weistack-agents" | tar -x -C ~/weistack-demo/agents
  ```

- **`step`, `story.py` and `teardown.py`:** add
  `-agents-dir ~/weistack-demo/agents -use-lan`. In `step`, add `-use-lan`
  at the end of the `agy mcp add` line. The connection is HTTPS, and each
  agent file carries the certificate to trust.
- **Steps 8, 9 and 10:** run the `weistack agent` and `weistack audit`
  commands on the cloud machine, as `sudo /usr/local/bin/weistack ...
  -service`. In step 10, move `cleaner`'s file as in step 3. For
  `story.py`, `-revoke` is
  `"ssh -t you@$CLOUD sudo /usr/local/bin/weistack agent revoke builder -now -service"`.

## When something goes wrong

| What you see | Why | What to do |
| --- | --- | --- |
| `Connection refused`, or `Failed to connect to 127.0.0.1 port 8780` | WeiStack is not running | start it in terminal 1 (step 1) |
| `address already in use`, or `weistack.db: timeout`, when WeiStack starts | another program uses port 8780, or this WeiStack already runs | stop the other one, then start WeiStack again |
| `weistack: command not found` | a new terminal | run the block of step 2 marked "every new terminal 2" |
| `step: command not found` | a new terminal | paste the `step` function again |
| `agy: command not found` | the terminal was open before `agy` was installed | open a new terminal 2 |
| `weistack mcp` refuses to start against `-iam=accept` | WeiStack runs without checking rights | start it with `-iam=enforce` (step 1) |
| an agent says that it has no `weistack_` tools | its server did not start, or the agent is suspended or revoked | `weistack agent list` shows its state |
| the builder is suspended | 20 refusals within 5 minutes stop an agent | `weistack agent resume builder`, then the step again |
| a step's **Check** does not match | the model took another way | run that step again; earlier steps need no repeat |
| `story.py` fails a check but the answer looks right | the check reads the cloud, not the answer | read `story-results/STEP.jsonl`, and `trail.py -agent NAME` |
| `story.py` says an agent used other tools | the session tried a file or a command, which the settings deny | run that step again |
| `weistack mcp ... -use-lan` cannot connect | the cloud machine's address changed, or a firewall closes port 8781 | make the agents again, or open the port |

## Not in this example

- **Public IPs are not confined by tags**: Huawei's action table lists no
  request tags for `eip:publicIps:create`, so the builder may create and
  bind public IPs anywhere. A tighter setup gives that to a separate
  agent, or reviews it, as this story does.
- **Servers do not boot**: WeiStack emulates the control plane only.
