# Example: approve before delete

*"My agent may change things, but deleting a database needs me."*

You give an AI agent a database to look after. At the end you have seen
three things:

- The agent restarts the database by itself. Nobody has to help.
- The agent tries to delete the database, and is stopped. It cannot let
  itself through.
- You read what it asks for and type `yes`. That one call works, once, and
  the log says who asked and who approved.

It runs on your computer, on WeiStack, which emulates Huawei Cloud. It
costs nothing and needs no cloud account.

**Time:** about 15 minutes. **Needs:** WeiStack v0.8.0 or later. You need
not know WeiStack, Terraform or AI agents.

No AI model takes part. [`agent.py`](agent.py) makes the calls that a model
would make, through `weistack mcp`, the server that a real AI client
connects to. So the guide goes the same way every time. The database is a
record too: it has a name, a state and an ID, but no MySQL runs.

## Words used here

| Word | Meaning |
| --- | --- |
| agent | a program, usually driven by an AI model, that works in the cloud by itself |
| RDS | Huawei Cloud's database service |
| Terraform | a tool that builds what a `.tf` file describes |
| policy | says what somebody may do |
| approval rule | says which of those calls a person must approve first |
| administrator | you: whoever holds WeiStack's own keys |
| service | a program that the computer itself keeps running, under a user of its own |
| `sudo` | runs one command as `root`, the user who may do everything on this computer |

## Before you start

You need **Linux** or **macOS**. On Windows, install Ubuntu with
[WSL](https://learn.microsoft.com/windows/wsl/install) and do everything in
it. Install:

- [Terraform](https://developer.hashicorp.com/terraform/install) 1.6 or later
- [Python](https://www.python.org/downloads/) 3.9 or later
- [jq](https://jqlang.org/download/), which reads JSON
- [Git](https://git-scm.com/downloads) and `curl`

There are two ways to run WeiStack. Choose one now:

| | With the service | From a terminal |
| --- | --- | --- |
| You need | `sudo`, and a computer without WeiStack on it. On Linux, systemd 247 or later. **On WSL or in a container, choose From a terminal** | nothing more |
| The agent runs as | a user of its own | you |
| So | the agent **cannot** approve its own calls | anything that runs as you can approve too, the agent included |
| Good for | real agents | trying it out |

The steps are the same. Where they differ, a step says **With the service**
or **From a terminal**: do only yours.

Paste one block at a time, and wait until it is done. IDs and times will
differ from the ones shown, and `...` stands for lines left out. All times
that WeiStack prints are in UTC, so they may differ from your clock.

Get this example, and go to its folder:

```bash
git clone https://github.com/victor-akande/weistack.git ~/weistack
cd ~/weistack/examples/approve-before-delete
mkdir -m 700 state
```

`state/` will hold everything that the guide writes, keys included, so only
you may open it. You delete it at the end.

**It worked if** `ls` shows `rules.json` and `state`, among others.

## 1. Download WeiStack

This downloads one file, and checks that it is the one that was released.
On Linux:

```bash
V=0.8.0
F="weistack_${V}_linux_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/').tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/$F"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep " $F\$" | sha256sum -c -
tar -xzf "$F" weistack
rm "$F"
```

On macOS:

```bash
V=0.8.0
F="weistack_${V}_darwin_$(uname -m | sed 's/x86_64/amd64/').tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/$F"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep " $F\$" | shasum -a 256 -c -
tar -xzf "$F" weistack
rm "$F"
```

It must say `OK`. Stop here if it does not. Then ask for the version:

```bash
./weistack version
```

```text
weistack ...
```

**It worked if** the version is 0.8.0 or later. Older ones do not know
approval rules, and do not say so.

## 2. Start WeiStack

### With the service

First check that this computer has no WeiStack yet. Step 13 deletes all its
data:

```bash
ls -d /etc/weistack/service.json /var/lib/weistack
```

It must say twice that there is no such file. **If it finds one, stop
here** and choose **From a terminal**, on another port: run
`export WEISTACK_PORT=8790` first, and add `-port 8790` to the start command.

Here `sudo` puts the program where only `root` can change it, and then sets
WeiStack up to run under a user of its own. It asks for your own password.
On Linux:

```bash
sudo install -m 0755 weistack /usr/local/bin/weistack
sudo /usr/local/bin/weistack service install
```

On macOS:

```bash
sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/weistack
sudo install -o root -g wheel -m 0755 weistack /usr/local/libexec/weistack/weistack
sudo /usr/local/libexec/weistack/weistack service install
```

It prints the addresses it listens on, `127.0.0.1:8780` among them. Then
load the short commands of this guide. The dot at the start makes them stay
in this terminal:

```bash
. ./use.sh service
```

### From a terminal

Open a **second terminal**. Start WeiStack there, and leave it running:

```bash
cd ~/weistack/examples/approve-before-delete
./weistack -persist -iam=enforce -tls-dir state/tls -data-dir state/data
```

It says `ready on http://127.0.0.1:8780`. `-iam=enforce` makes it check who
sends each request and what they may do, and approval rules need that. The
service always does it.

Go back to the **first terminal**, and stay there for the rest of the
guide. Load the short commands. The dot at the start makes them stay in
this terminal:

```bash
. ./use.sh terminal
```

### Both

```text
ready: ws, tf, new_agent and agent
```

| Command | What it does |
| --- | --- |
| `ws ...` | WeiStack's own command, as you, the administrator. With the service it is short for `sudo weistack ... -service` |
| `tf ...` | Terraform, with your keys, for WeiStack only |
| `new_agent` | makes the agent |
| `agent TASK` | the agent does a task |

**It worked if** you see the `ready:` line. If you close this terminal
later, open a new one, go to this folder, and load `use.sh` again.

**If `service install` refuses:** on WSL or in a container, choose **From a
terminal**. If it names a folder, others than `root` may change that folder.

## 3. Make the agent

**With the service**, first make a user on this computer for the agent. It
has no password and may not use `sudo`:

```bash
sudo ./user.sh add
```

**Both.** The agent also needs a name and a key in the cloud. Its policy,
[`policy.json`](policy.json), lets it list, create, restart and delete
databases, and nothing else:

```bash
new_agent
```

```text
agent builder created: policy custom, sessions of up to 1h0m0s
  user and agency weistack-agent-builder, in account d239441f3a1c99e9a0f47678c95f4f08
  agent file: state/agent.json
warning: the agent file holds a key that can start sessions as the agent: keep it private
```

With the service, the key goes straight to the agent's own user instead of
`state/agent.json`.

**With the service**, check that the agent's user cannot reach WeiStack's
files or keys:

```bash
as_agent "$WEISTACK_BIN" doctor -require separated
```

**It worked if** you see `agent builder created` and, with the service,
`level: Checked, separated`. **If `doctor` says something else**, the line
with `fail` tells you what to change.

## 4. Build the database

[`infra/main.tf`](infra/main.tf) describes one private network with one
database in it, `orders`. First Terraform downloads its Huawei Cloud
plugin, which can take a few minutes:

```bash
tf init
```

```text
...
Terraform has been successfully initialized!
...
```

Then it builds. It lists what it will make and asks: type `yes`. This takes
about a minute:

```bash
tf apply
```

```text
...
Apply complete! Resources: 5 added, 0 changed, 0 destroyed.
```

Let the agent look at it:

```bash
agent look
```

```text
database orders: ACTIVE
```

**It worked if** you see `ACTIVE`. **If `tf` says `no keys` or
`connection refused`**, do step 2 again. In the terminal that runs WeiStack
you may see lines with `501`: Terraform asks for details that WeiStack does
not emulate, and goes on without them.

## 5. Say what needs your approval

The rule is in [`rules.json`](rules.json):

```json
{
  "version": 1,
  "rules": [
    {
      "id": "delete-a-database",
      "actions": ["rds:instance:deleteInstance"],
      "principals": ["agent:builder"]
    }
  ]
}
```

In words: when the agent `builder` wants to delete a database, a person
must approve it first. Check the file before you use it. This changes
nothing:

```bash
./weistack approvals rules test -f rules.json
```

```text
rule delete-a-database      1 action   rds:instance:deleteInstance (some principals)
changing actions            302: 0 covered, 1 partly, 301 not
against the starter         missing: ecs:cloudServers:deleteServers, ...; partly covered: rds:instance:deleteInstance
This does not say your rules are complete. It says what they leave out.
```

| Line | Meaning |
| --- | --- |
| `rule` | the rule names one action, for some callers only: this one agent |
| `changing actions` | WeiStack knows 302 actions that change something. Your rule holds back one of them, and `partly`, because it is for one agent |
| `against the starter` | dangerous actions that WeiStack's own starting rules hold back, and yours do not. That is fine here: the agent's policy does not allow them |

Now put the rule in force:

```bash
ws approvals rules apply - < rules.json
```

```text
...
added                       delete-a-database
removed                     none
changed                     none
In force now.
...
```

**It worked if** you see `In force now.` **If you see a message about the
file**, `rules.json` was changed: `git checkout rules.json` brings it back.

## 6. The agent restarts the database

No rule names a restart, so the agent just does it:

```bash
agent restart
```

```text
restart orders: accepted, 202
the database is up again
```

**It worked if** you see both lines. `202` means that the cloud has
accepted the work.

## 7. The agent wants to delete it

```bash
agent delete
```

```text
delete orders: refused, 403 WeiStack.0901
This request needs a person's approval. It is waiting as ap-jdch7agsctrstbzk: the administrator can approve it with "sudo weistack approve ap-jdch7agsctrstbzk -service" (without the service: "weistack approve ap-jdch7agsctrstbzk"). Send the same request again once it is approved.
```

Its policy allows the call, but your rule holds it back. The call now waits
for you, for 30 minutes, under the ID that begins with `ap-`. The database
is still there:

```bash
agent look
```

```text
database orders: ACTIVE
```

Copy **your** ID into this line, in place of the one shown:

```bash
ID=ap-jdch7agsctrstbzk
```

**It worked if** the first command says `WeiStack.0901` and the second
`ACTIVE`. **If the database is gone**, no rule was in force: do step 5, then
`tf apply`, then this step again.

## 8. The agent tries to approve it itself

The agent runs the command from the message, with the only keys it has, and
says `yes` at once:

```bash
agent approve "$ID"
```

```text
weistack: under -iam=enforce the admin API answers only the administrator's credentials (-admin-access-key, or the keys in admin-credentials.json)
```

Its keys are good for databases, not for approvals. **With the service**, it
cannot borrow yours either. Your keys are in a folder that its user cannot
open, and it may not use `sudo`. Try both:

```bash
as_agent "$WEISTACK_BIN" approve "$ID"
as_agent sudo -n "$WEISTACK_BIN" approve "$ID" -service
```

The first finds no administrator keys. The second stops because `sudo`
wants a password, and the agent's user has none.

**From a terminal**, this protection is missing. The agent runs as you, so
it could read your keys in `state/tls` and approve its own call. That is
why real agents need the service.

**It worked if** every attempt is refused. Check that the call still waits:

```bash
ws approvals status
```

```text
Mode        administrator
Available   yes
Rules       1 (epoch 2)
Waiting     1
  ap-jdch7agsctrstbzk  rds DELETE  weistack-agent-builder  1 resource  until
    |> 04:52:58
```

## 9. You approve it

Now you are the person. This shows the whole call, and asks:

```bash
ws approve "$ID"
```

```text
Approval ap-jdch7agsctrstbzk, waiting until 04:52:58
  Asked by   weistack-agent-builder, session builder-c66b16, at 04:22:58
  Identity   account d239441f3a1c99e9a0f47678c95f4f08, agency
    |> 93ae4e9dae55b0748aaba85235a01a9c, key 9C9CP4MOQ3GPLGZIX4FL
  Started by key K45I2LPKHTFN1R0AOZGM of weistack-agent-builder
    |> (65afae0994ec14c3b3be06b76eb7c4ae)
  Call       DELETE /v3/e38e1ee319b41987911601a82e2e858b/instances/6779b9ba3c9b
    |> ac65bf30ecc827074157in01 (rds, ap-southeast-1)
  Body       none
  Set        02df3a1b59337885

It acts on 1 resource:
  rds:instance:deleteInstance   orders   6779b9ba3c9bac65bf30ecc827074157in01
    |>  created 2026-12-28 04:22:25   [rule delete-a-database]

This lets exactly this call through, once, within 10 minutes. It is for the
resources listed, whatever their tags and settings are by then.
Type yes to approve, anything else to stop:
```

`|>` begins the rest of a line that was too long. Your window may be wider
and have fewer of them. Read three things before you answer:

- **Asked by:** the agent `builder`.
- **Call:** `DELETE`.
- **It acts on 1 resource:** the database `orders`, and nothing else.

Type `yes` and press Enter:

```text
Approved. The same call works once, until 04:32:58.
```

**It worked if** you see `Approved.` **If it says that the approval has
expired**, more than 30 minutes have passed: do step 7 again, with the new
ID.

## 10. The agent asks again

Nothing has been deleted yet. An approval only opens the door; the agent
has to send the same call again:

```bash
agent delete
```

```text
delete orders: accepted, 202
the database is gone
```

**It worked if** you see both lines. **If it says `WeiStack.0901` again**,
more than 10 minutes have passed since your `yes`, or you have applied the
rules again, which ends every approval: approve the new ID.

## 11. The next database needs a new yes

Was that `yes` good for ever? Build the database again, and type `yes`.
Terraform warns `Resource not found`. That is expected: the agent has
deleted it.

```bash
tf apply
```

```text
...
Apply complete! Resources: 1 added, 0 changed, 0 destroyed.
```

The new database has the same name. The agent tries to delete it:

```bash
agent delete
```

```text
delete orders: refused, 403 WeiStack.0901
This request needs a person's approval. It is waiting as ap-v4adkgc2ftd9jqtm: the administrator can approve it with "sudo weistack approve ap-v4adkgc2ftd9jqtm -service" (without the service: "weistack approve ap-v4adkgc2ftd9jqtm"). Send the same request again once it is approved.
```

It has to ask again, under a new ID. Your approval was for one call on one
database, and it is used up. Copy the new ID, and this time say no:

```bash
ID=ap-v4adkgc2ftd9jqtm
```

```bash
ws approve "$ID" -deny
```

```text
Denied.
```

The agent is told so when it tries again:

```bash
agent delete
```

```text
delete orders: refused, 403 WeiStack.0903
A person denied this request (ap-v4adkgc2ftd9jqtm). Do not send it again; ask them what they want instead.
```

**It worked if** the last answer is `WeiStack.0903`. A no holds for 10
minutes. After that, the agent may ask you again.

## 12. Who asked, and who approved?

WeiStack writes every request to its audit log. [`who.jq`](who.jq) picks out
the lines about approvals:

```bash
ws audit tail -n 1000 -output json | jq -rf who.jq
```

```text
04:22:58  ap-jdch7agsctrstbzk  the agent builder calls DeleteInstance: 403 WeiStack.0901
            its reason: nobody has used this database today; delete it to save money
04:22:58  ap-jdch7agsctrstbzk  the agent builder tries to approve it: 403
04:22:58  ap-jdch7agsctrstbzk  approved by admin
04:22:58  ap-jdch7agsctrstbzk  used by the agent builder
04:22:58  ap-jdch7agsctrstbzk  the agent builder calls DeleteInstance: 202 accepted
            its reason: nobody has used this database today; delete it to save money
04:23:36  ap-v4adkgc2ftd9jqtm  the agent builder calls DeleteInstance: 403 WeiStack.0901
            its reason: nobody has used this database today; delete it to save money
04:23:36  ap-v4adkgc2ftd9jqtm  denied by admin
04:23:36  ap-v4adkgc2ftd9jqtm  the agent builder calls DeleteInstance: 403 WeiStack.0903
            its reason: nobody has used this database today; delete it to save money
```

- **Who asked** is certain: WeiStack checked the signature on the call.
- **Its reason** is what the agent said. Treat it as a claim.
- **`admin`** is whoever used the administrator's keys. The log does not
  know which person that was.

Last, check that nobody has changed the log itself:

```bash
ws audit verify
```

```text
audit log intact: 140 events (1 to 140) in 1 segments, 2 checkpoints, in ...
```

**It worked if** you see `approved by admin`, and `intact`.

## 13. Clean up

Destroy the network and the database. Type `yes`. Terraform uses your keys,
and the rules do not hold back the administrator:

```bash
tf destroy
```

```text
...
Destroy complete! Resources: 5 destroyed.
```

Remove the rule. Type `yes`:

```bash
ws approvals init -reset
```

```text
This removes every approval rule. Calls will not wait for a person until you apply rules again.
Type yes to go on:
In force now.
```

What is in force now is no rules at all. Check it:

```bash
ws approvals status
```

```text
Mode        administrator
Available   yes
Rules       0 (epoch 3)
Waiting     0
```

Remove the agent, and check:

```bash
ws agent revoke builder -now
ws agent list
```

```text
agent builder revoked: its user, key and agency are deleted, and its sessions ended now
no agents: weistack agent create NAME -policy readonly makes one
```

**With the service**, one more line comes first, about the agent's file. The
next block deletes that file with the agent's user, then the service and its
program. **Its second line deletes everything in this WeiStack:**

```bash
sudo ./user.sh remove
sudo "$WEISTACK_BIN" service uninstall -purge -yes && sudo rm "$WEISTACK_BIN"
```

Check that both are gone. `ls` must say that there is no such file, and
`id` that there is no such user:

```bash
ls /etc/weistack/service.json
id agent-builder
```

**From a terminal**, stop WeiStack in the second terminal with Ctrl+C, and
close that terminal.

**Both.** Delete what the guide wrote, keys and passwords included:

```bash
rm -rf state weistack infra/.terraform
```

**It worked if** `ls state` finds nothing. `~/weistack` is the copy of the
example; delete it if you do not need it.

## What this does not protect against

- **An agent that runs as you.** Without the service, or when you start the
  agent from your own account, it can do what you can do: read your keys,
  or use `sudo` while your password is still remembered. Then a rule is a
  reminder and not a lock. Give the agent a user of its own, as here.
- **Calls that no rule names.** Your rule holds back one action. An agent
  with a wider policy could delete the backups, or a server.
  `./weistack approvals rules starter` prints a longer list to start from.
- **The administrator's keys.** Rules do not hold them back, as `tf destroy`
  showed. Never give them to an agent.
- **A `yes` without reading.** WeiStack shows you exactly what the call does.
  It cannot say whether that is a good idea, and it does not show you the
  agent's reason: ask the agent, or look in the audit log.
- **Not knowing who said yes.** Everybody who may use `sudo` here can
  approve, and the log calls all of them `admin`.
- **Calls that nobody can approve.** WeiStack refuses some calls outright
  when a rule names them, because it cannot show you all that they do.
  [Approvals](../../docs/approvals.md#what-approvals-do-not-cover) lists
  them, with the other limits.

Waiting calls and approvals are kept in memory only. If WeiStack restarts,
the agent has to ask again. The rules stay.

## Run it all at once

[`test.sh`](test.sh) runs the commands above in this order, and compares
the answers with the ones printed here. It leaves out `git clone`, `cd` and
the download, takes each `ID` from the answer itself, and without the
service it uses a free port. Do step 1 first. It takes about two minutes. CI
runs it on Linux and macOS, both ways:

```bash
WEISTACK=./weistack ./test.sh terminal     # changes nothing on this computer
WEISTACK=./weistack ./test.sh service      # with sudo: installs the service, and removes it
```

## What to try next

- **Connect a real agent.** `weistack mcp` works with any AI client: see
  [AI agents](../../docs/agents.md#connect-an-mcp-client). When a call
  waits, the agent is told to ask you, and that it cannot approve it itself.
- **Hold back more.** Add `rds:instance:restart` to `actions` in
  `rules.json`, apply it again, and let the agent restart the database.
- **Refuse, and do not wait.** In CI there is nobody to ask. Start WeiStack
  with `-approvals=deny`, and such calls are refused at once.
- **Watch what agents change**, and be alerted, in
  [AI agents run staging safely, and on the record](../agents-on-the-record/README.md).

## When something goes wrong

| What you see | Why | Fix |
| --- | --- | --- |
| `connection refused` | WeiStack is not running | step 2 |
| `command not found: ws`, `tf` or `agent` | this is a new terminal | go to this folder, and load `use.sh` again (step 2) |
| `state/ca.pem: No such file or directory` | you are in another folder, or `state/` is missing | `cd ~/weistack/examples/approve-before-delete`, then, if it is missing, `mkdir -m 700 state` |
| `address already in use` | another WeiStack runs on this computer | stop it, or use another port (step 2) |
| `no such approval`, or `usage: weistack approve ID` | the ID is the one printed in this guide, or `$ID` is empty in a new terminal | `ID=` and your own ID, from `ws approvals status` |
| `WeiStack.0902` | the call still waits for you | step 9, with the ID in the message |
| `409 DBS.200011` | the database is busy, for example with a restart. If you had approved the call, that approval is now used up | wait a few seconds, run `agent delete` again, and approve the new ID |
| `uninstall -purge` stops and lists paths | it could not look there, for example on a network disk | check that nothing there belongs to `weistack`, then add `-purge-unread-ok` after `-yes` |
