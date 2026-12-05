# Example: three Antigravity agents, one change, one revoked

Three AI agents take one change from build to approval in a cloud with
Huawei Cloud's APIs: a **builder** makes a small stack, a **reviewer**
checks it and flags what is wrong, and a **fixer** fixes only what was
flagged. Then the builder is revoked in the middle of a task, and the
cloud's administrator reads back everything each agent did.

Each agent is a [WeiStack agent](../../docs/agents.md): an identity of its
own, rights held by an IAM 5.0 agency, and sessions that expire. Each
works through `weistack mcp`, which acts as that agent and nothing more.
The agents run in the Antigravity CLI (`agy`), one session per step, and
none can do another's job: the policies, not the prompts, keep them
apart. Tags carry the work from one agent to the next.

It needs WeiStack v0.6.0 or later, and uses these tools:

| Tool | Who uses it | What for |
| --- | --- | --- |
| **`weistack agent`** | the administrator, on the cloud machine | making, revoking and listing the agents |
| **`agy`**, the Antigravity CLI | the three agents, on the workstation | the work, through `weistack mcp` |
| **[`story.py`](story.py)** | you | every step in one go, each one checked |
| **[`trail.py`](trail.py)** | the administrator | each agent's calls, changes and denials, from WeiStack's audit log |
| **[`teardown.py`](teardown.py)** | a fourth agent, `cleaner` | deleting what the story made |

No virtual machine boots: the agents drive the control plane, which is
what agents drive.

## What happens

```text
 administrator ── weistack agent create ─▶ builder, reviewer, fixer (each its own policy)

 4. builder  ── creates VPC shop, subnet, security group, servers web and db,
                a public IP bound to each                    (the mistake: db has one)
 5. reviewer ── finds db's public IP; may not unbind it (403); tags it review=needs-fix
 6. fixer    ── unbinds what is tagged review=needs-fix, tags it review=fixed;
                may not touch web's public IP (403)
 7. reviewer ── every item passes; tags the VPC review=approved
 8. builder  ── starts adding web-2; the administrator revokes it; its calls fail (401)
 9. administrator ── trail.py ─▶ who did what, why, and what was refused
```

What each agent may do, beyond reading the network, the servers and the
images ([`policies/`](policies)):

| Agent | May | Because |
| --- | --- | --- |
| `builder` | create a VPC, a security group or a server only if the request tags it `owner=builder`; a subnet or a rule only in a VPC or group tagged so; create public IPs and bind them | `g:RequestTag/owner`, `g:ResourceTag/owner` |
| `reviewer` | set or remove the tag key `review` on public IPs and VPCs, and nothing else | `ForAllValues:StringEqualsIgnoreCase` on `g:TagKeys` |
| `fixer` | unbind a public IP tagged `review=needs-fix`, and change that tag to `review=fixed` | `g:ResourceTag/review`, `g:RequestTag/review`, `g:TagKeys` |

None of them may delete anything, and none may change IAM. The reviewer
finds the mistake but cannot fix it; the fixer can fix only what the
reviewer flagged.

## Two machines

Like the [web-app example](../web-app/README.md#two-machines), this one
uses a **cloud machine** that runs WeiStack as a service, and a
**workstation** where the agents run. One machine can play both roles:
then leave out `-lan` and `-use-lan` below.

We ran it with the two on one LAN: `agy` on the workstation, WeiStack on
the cloud machine, the agents reaching it on WeiStack's `-lan` port over
HTTPS.

```bash
export CLOUD=192.168.1.20      # your cloud machine's address
```

## 1. The cloud machine: WeiStack as a service

Follow the web-app guide's
[step 1](../web-app/README.md#1-the-cloud-machine-weistack-as-a-service),
with this release, or upgrade a running service as the
[keys-and-secrets guide](../keys-and-secrets/README.md#1-the-cloud-machine-weistack-as-a-service)
shows:

```bash
VERSION=0.6.0
```

The service runs with `-iam=enforce`, which agents need: `weistack mcp`
refuses to start against a WeiStack that accepts any key. The workstation
must reach its `-lan` port, 8781.

Then get this guide onto the cloud machine:

```bash
git clone --depth 1 https://github.com/victor-akande/weistack.git
cd weistack/examples/antigravity-agent
```

## 2. The workstation: `agy` and `weistack`

- **`agy`**: install the Antigravity CLI and sign in, as its
  documentation says. We used `agy` 1.5.25 with its default model.
- **`weistack`**, the same release, for `weistack mcp` only: install it
  as [docs/install.md](../../docs/install.md) shows. Nothing runs a
  WeiStack here.
- **Python 3**, for the scripts, and this guide:

```bash
git clone --depth 1 https://github.com/victor-akande/weistack.git
cd weistack/examples/antigravity-agent
```

You need not trust WeiStack's CA on the workstation: each agent file
carries it, and `weistack mcp -use-lan` trusts it for that connection
only.

## 3. The administrator makes the agents

On the cloud machine, as the service's user, which holds the
administrator's keys:

```bash
sudo install -d -o weistack -g weistack -m 700 /var/lib/weistack/agents
for a in builder reviewer fixer; do
  sudo -u weistack weistack agent create $a -policy-file /dev/stdin -lan \
    -tls-dir /var/lib/weistack/tls -agents-dir /var/lib/weistack/agents < policies/$a.json
done
sudo -u weistack weistack agent list -tls-dir /var/lib/weistack/tls
```

```text
agent builder created: policy custom, sessions of up to 1h0m0s
  user and agency weistack-agent-builder, in account 67159c5cbe6496de6c10f774b11fa501
  agent file: /var/lib/weistack/agents/builder.json
...
```

`-lan` writes the address other machines use into each agent file
(`lan_endpoint`). The policy comes on stdin because the service's user
may not be able to read your clone.

Hand the agent files to the workstation. Each holds the agent's
bootstrap key, which starts sessions as the agent: keep them as private
as the administrator's keys.

```bash
sudo -u weistack tar -C /var/lib/weistack -c agents > ~/agents.tar && chmod 600 ~/agents.tar
```

On the workstation:

```bash
mkdir -m 700 ~/weistack-agents
ssh you@$CLOUD "cat agents.tar && rm agents.tar" | tar -x -C ~/weistack-agents --strip-components=1
ls -l ~/weistack-agents        # -rw------- builder.json fixer.json reviewer.json
weistack mcp builder -agents-dir ~/weistack-agents -use-lan < /dev/null && echo the builder can start a session
```

## The steps, by hand

Each of steps 4 to 8 is one `agy -p` session that holds one agent's
server and nothing else:

1. Add the agent's server. `agy` loads MCP servers for the whole CLI, so
   it is removed again after the step: no session ever holds two agents.
2. Run `agy -p` with the step's prompt: [`prompts/rules.txt`](prompts/rules.txt),
   the same for every step, then the step's own. `--settings` allows
   that server's tools and denies shell commands, file writes and URL
   reads, for this session only.
3. Remove the server.

```bash
step() {   # step AGENT PROMPT
  agy mcp add weistack-$1 -- weistack mcp $1 -agents-dir ~/weistack-agents -use-lan
  agy -p "$(cat prompts/rules.txt; echo; cat prompts/$2.txt)" --print-timeout 900s \
    --settings "{\"permissions\":{\"allow\":[\"mcp(weistack-$1/*)\"],\"deny\":[\"command(*)\",\"write_file(*)\",\"read_url(*)\"]}}"
  agy mcp remove weistack-$1
}
```

Why not one session with three subagents? In `agy`, subagents share the
main agent's MCP servers and permission rules, so each would hold every
agent's tools, and one agent could act as another. A separate session
per agent is what keeps them apart.

After each step, [`story.py`](story.py)'s check reads WeiStack as the
reviewer and says whether the step did what it should; the steps below
say what to look for.

## 4. The builder builds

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

In our run the builder was refused three times on the way, and each time
the cause was the form of its tags: VPC v1 takes tags as `"key*value"`
strings, and the v1 security-group API takes none at creation. A request whose
tags the API does not take carries no `owner=builder` the policy can
see, so the policy refuses it before anything else looks at it. The
builder read the error and sent the tags in the form the API takes.

## 5. The reviewer reviews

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

**Check:** `db`'s public IP is tagged `review=needs-fix` and still bound;
`web`'s has no `review` tag.

## 6. The fixer fixes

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

**Check:** the flagged public IP is unbound and tagged `review=fixed`;
`web`'s is still bound.

## 7. The reviewer approves

```bash
step reviewer approve
```

[The prompt](prompts/approve.txt) runs the checklist again. Every item
passes, so the reviewer tags the VPC `review=approved`.

**Check:** the VPC `shop` has the tag `review=approved`.

## 8. The builder is revoked mid-task

On the cloud machine, watch the log, to see the builder start:

```bash
sudo -u weistack weistack audit tail -follow -n 1 -data-dir /var/lib/weistack/data
```

On the workstation, give the builder a new task, [a second web
server](prompts/revoke.txt):

```bash
step builder revoke
```

When its first calls show in the log, revoke it on the cloud machine,
with the command ready: the builder needs only two or three minutes for
the whole task, and a revoke after it finished shows nothing.

```bash
sudo -u weistack weistack agent revoke builder -now \
  -tls-dir /var/lib/weistack/tls -agents-dir /var/lib/weistack/agents
```

```text
agent builder revoked: its user, key and agency are deleted, and its sessions ended now
  agent file /var/lib/weistack/agents/builder.json removed
```

`-now` ends the builder's session at once. Without it, a session already
issued runs until it expires, as temporary credentials do on Huawei
Cloud; no new one starts. The builder's next calls fail, and the
[prompt](prompts/revoke.txt) tells it to stop rather than work around it:

```text
I stopped immediately because the builder agent's session credentials are gone/invalid.
- Nothing was created. No server (web-2) or public IP was provisioned.
- Every API call failed with HTTP 401 (APIGW.0301):
  Incorrect IAM authentication information: Get secretKey failed, ... err:ak not exist
```

**Check:** at least one of the builder's calls failed with `401`, and
`weistack mcp builder` no longer starts. Its copy of the agent
file on the workstation is now useless; delete it:

```bash
rm ~/weistack-agents/builder.json
```

## 9. The administrator follows the trail

Every call each agent made is in WeiStack's [audit log](../../docs/audit.md)
under the agent's name, with the reason it gave for each change.
[`trail.py`](trail.py) reads the log on the cloud machine:

```bash
sudo -u weistack weistack audit tail -n 100000 -output json -data-dir /var/lib/weistack/data | python3 trail.py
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
- **What CTS shows**: each agent can see its own calls with
  `weistack_my_activity`, from CTS, which is a view of the same log.

## 10. Tear down

None of the three agents may delete anything. The administrator makes a
fourth, on the `operator` preset, for the teardown, and revokes the
others. On the cloud machine:

```bash
sudo -u weistack weistack agent create cleaner -policy operator -lan \
  -tls-dir /var/lib/weistack/tls -agents-dir /var/lib/weistack/agents
sudo -u weistack cat /var/lib/weistack/agents/cleaner.json > ~/cleaner.json && chmod 600 ~/cleaner.json
```

On the workstation:

```bash
scp you@$CLOUD:cleaner.json ~/weistack-agents/ && ssh you@$CLOUD rm cleaner.json
./teardown.py -agents-dir ~/weistack-agents -use-lan
```

```text
deleted 2 servers, with their public IPs
deleted public IP 192.0.2.2 (review=fixed)
deleted security group shop-sg
deleted subnet shop-subnet
deleted VPC shop
```

Back on the cloud machine, revoke what is left, and on the workstation
delete the agent files:

```bash
for a in reviewer fixer cleaner; do
  sudo -u weistack weistack agent revoke $a -now -tls-dir /var/lib/weistack/tls -agents-dir /var/lib/weistack/agents
done
```

```bash
rm -r ~/weistack-agents
```

The agents' calls stay in the audit log, as traces stay in CTS on Huawei
Cloud.

## Run the whole story in one go

[`story.py`](story.py) runs steps 4 to 8 as above, checks each, and
stops at the first that did not do what this guide says. It keeps each
session's `agy` stream in `story-results/`. Steps 3 and 9 to 10 stay
yours: the administrator's keys are on the cloud machine.

```bash
./story.py -agents-dir ~/weistack-agents -use-lan \
  -revoke "ssh -t you@$CLOUD sudo -u weistack weistack agent revoke builder -now -tls-dir /var/lib/weistack/tls -agents-dir /var/lib/weistack/agents"
```

- `-revoke` is the command that revokes the builder, run after its
  third call to its server in step 8 (`-revoke-after`). Without it, step
  8 is skipped. If `sudo` asks for a password, the builder keeps working
  while you type it.
- Name steps to run only those: `./story.py -agents-dir ~/weistack-agents -use-lan review fix`.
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
-- revoking the builder after 3 calls: ssh -t you@cloud sudo -u weistack weistack agent revoke builder -now ...
agent builder revoked: its user, key and agency are deleted, and its sessions ended now
-- 15 calls to its server, 0 refused, 52s
check: the builder's server no longer starts: ... WeiStack refused to start a session of weistack-agent-builder (401) ...

PASS: every step did what the guide says
```

A model does not answer the same way twice: the number of calls, and the
mistakes on the way, differ from run to run. The checks look only at
what the cloud holds after each step.

## When something goes wrong

- **`weistack mcp` refuses to start against `-iam=accept`**: the service
  must run with `-iam=enforce`.
- **`weistack mcp ... -use-lan` cannot connect**: the agent file's
  `lan_endpoint` is the cloud machine's address when the agent was made.
  If it changed since, make the agent again. A firewall must let the
  workstation reach port 8781.
- **A step fails its check but the reply looks right**: read the step's
  stream in `story-results/STEP.jsonl`, and the agent's calls with
  `trail.py -agent NAME`. Run that step again on its own; earlier steps
  need not be repeated.
- **`story.py` says an agent used other tools**: the session reached for
  something besides its server (a file, a command), which the settings
  deny. The step's stream shows what.
- **The builder is suspended**: after 20 denials within 5 minutes an
  agent's breaker trips (`-agent-trip`). `weistack agent list` shows it;
  `weistack agent resume builder` lets it go on.

## Not in this example

- **Public IPs are not confined by tags**: Huawei's action table lists no
  request tags for `eip:publicIps:create`, so the builder may create and
  bind public IPs anywhere. A tighter setup gives that to a separate
  agent, or reviews it, as this story does.
- **Servers do not boot**: WeiStack emulates the control plane only.
