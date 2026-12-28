# Example: approve before delete

*"My agent may change things, but deleting a database needs me."*

You give a real AI agent a database to look after. At the end you have seen
three things:

- The agent restarts the database by itself. Nobody has to help.
- The agent tries to delete the database, and is stopped. It has no way to
  let itself through, so it asks you.
- You read what it asks for and type `yes`. That one call works, once, and
  the log says who asked and who approved.

It runs on your computer, on WeiStack, which emulates Huawei Cloud. You need
no cloud account. The database is a record: it has a name, a state and an
ID, but no MySQL runs.

**Time:** about 20 minutes. **Needs:** Linux, macOS or Windows, WeiStack
v0.8.0 or later, and an account for Claude Code, the agent of this guide.
You need not know WeiStack, Terraform or AI agents.

**Cost:** the agent works four times, for about 15 seconds each. That took
0.15 US dollars in our run, at API prices. With a Claude subscription it
counts towards your usage instead. Everything else is free.

## Words used here

| Word | Meaning |
| --- | --- |
| agent | a program, driven by an AI model, that works in the cloud by itself |
| Claude Code | an AI agent that runs in a terminal |
| MCP | the way an AI agent is given tools. `weistack mcp` gives it WeiStack's |
| RDS | Huawei Cloud's database service |
| Terraform | a tool that builds what a `.tf` file describes |
| policy | says what somebody may do |
| approval rule | says which of those calls a person must approve first |
| administrator | you: whoever holds WeiStack's own keys |

## Before you start

Install these:

- [Claude Code](https://code.claude.com/docs/en/setup). Then run `claude`
  once, sign in, and leave it with `/exit`
- [Terraform](https://developer.hashicorp.com/terraform/install) 1.6 or later
- [Git](https://git-scm.com/downloads)
- on Linux and macOS, `curl` and [jq](https://jqlang.org/download/), which
  reads JSON

On Windows, everything happens in **PowerShell**: press Start, type
`powershell`, and press Enter. You do not need administrator rights or WSL.

**How to use the blocks.** Paste one block at a time, and wait until it is
done. In PowerShell, right-click to paste, then press Enter. Where a step
says **Linux and macOS** or **Windows**, use only yours. All other blocks
are the same everywhere. IDs and times will differ from the ones shown, and
`...` stands for lines left out. WeiStack's times are in UTC.

Get this example, and go to its folder. **Linux and macOS:**

```bash
git clone https://github.com/victor-akande/weistack.git ~/weistack
cd ~/weistack/examples/approve-before-delete
mkdir -m 700 state
```

**Windows:**

```powershell
git clone https://github.com/victor-akande/weistack.git "$HOME\weistack"
cd "$HOME\weistack\examples\approve-before-delete"
mkdir state
```

`state` will hold everything that the guide writes, keys included. You
delete it at the end.

**It worked if** `ls` shows `rules.json` and `state`, among others.

## 1. Download WeiStack

This downloads one file, and checks that it is the one that was released.
**Linux:**

```bash
V=0.8.0
F="weistack_${V}_linux_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/').tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/$F"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep " $F\$" | sha256sum -c -
tar -xzf "$F" weistack
rm "$F"
```

**macOS:**

```bash
V=0.8.0
F="weistack_${V}_darwin_$(uname -m | sed 's/x86_64/amd64/').tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/$F"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep " $F\$" | shasum -a 256 -c -
tar -xzf "$F" weistack
rm "$F"
```

**Windows:**

```powershell
$V = '0.8.0'
$F = "weistack_${V}_windows_amd64.zip"
$From = "https://github.com/victor-akande/weistack/releases/download/v$V"
$ProgressPreference = 'SilentlyContinue'   # the progress bar makes it slow
Invoke-WebRequest "$From/$F" -OutFile "state\$F" -UseBasicParsing
Invoke-WebRequest "$From/checksums.txt" -OutFile state\checksums.txt -UseBasicParsing
$Line = Get-Content state\checksums.txt | Where-Object { $_.EndsWith("  $F") }
if ($Line -and $Line.Split(' ')[0] -eq (Get-FileHash "state\$F").Hash) {
    Expand-Archive "state\$F" state\download -Force
    Move-Item state\download\weistack.exe . -Force
    Unblock-File weistack.exe
    "${F}: OK"
} else { 'The download is damaged: run this block again' }
```

It must say `OK`. Stop here if it does not. Then ask for the version. **Linux
and macOS:**

```bash
./weistack version
```

**Windows:**

```powershell
.\weistack.exe version
```

```text
weistack ...
```

**It worked if** the version is 0.8.0 or later. Older ones do not know
approval rules, and do not say so.

## 2. Start WeiStack

Open a **second window**, a terminal or PowerShell. Start WeiStack there,
and leave it running. **Linux and macOS:**

```bash
cd ~/weistack/examples/approve-before-delete
./weistack -persist -iam=enforce -tls-dir state/tls -data-dir state/data
```

**Windows:**

```powershell
cd "$HOME\weistack\examples\approve-before-delete"
.\weistack.exe -persist -iam=enforce -tls-dir state/tls -data-dir state/data
```

It says `ready on http://127.0.0.1:8780`. `-iam=enforce` makes it check who
sends each request and what they may do. Approval rules need that. If
Windows asks about the firewall, cancel: this guide stays on your computer.

Go back to the **first window**, and stay there. Load the short commands of
this guide. The dot at the start makes them stay in this window. **Linux and
macOS:**

```bash
. ./use.sh terminal
```

**Windows.** The first line lets this one window run scripts:

```powershell
Set-ExecutionPolicy -Scope Process RemoteSigned -Force
. .\use.ps1
```

```text
ready: ws, tf, new_agent, agent, databases and trail
```

| Command | What it does |
| --- | --- |
| `ws ...` | WeiStack's own command, as you, the administrator |
| `tf ...` | Terraform, with your keys, for WeiStack only |
| `new_agent` | makes the agent's identity in the cloud |
| `agent "TASK"` | gives the task to the AI agent, and prints its answer |
| `databases` | lists the databases in WeiStack |
| `trail` | shows what the agent did, from WeiStack's log |

**It worked if** you see the `ready:` line. If you close this window later,
open a new one, go to this folder, and do this last block again.

## 3. Make the agent

The agent needs a name and a key in the cloud. Its policy,
[`policy.json`](policy.json), lets it list, create, restart and delete
databases, and nothing else:

```sh
new_agent
```

```text
agent builder created: policy custom, sessions of up to 1h0m0s
  user and agency weistack-agent-builder, in account a00aa1b38828c401c5fc2b4a9ab022fb
  agent file: ...
warning: the agent file holds a key that can start sessions as the agent: keep it private
```

**It worked if** you see `agent builder created`.

**What the AI can and cannot do.** `agent` starts Claude Code with WeiStack's
tools and nothing else: no shell, no files, and none of your own settings.
That matters. The agent runs as you, so with a shell it could read your keys
in `state` and approve its own calls. The options are in
[`use.sh`](use.sh) and [`use.ps1`](use.ps1), in the function `agent`.

## 4. Build the database

[`infra/main.tf`](infra/main.tf) describes one private network with one
database in it, `orders`. First Terraform downloads its Huawei Cloud
plugin, which can take a few minutes:

```sh
tf init
```

```text
...
Terraform has been successfully initialized!
...
```

Then it builds. It lists what it will make and asks: type `yes`. This takes
about a minute:

```sh
tf apply
```

```text
...
Apply complete! Resources: 5 added, 0 changed, 0 destroyed.
```

```sh
databases
```

```text
orders  created 05:46:59
```

**It worked if** you see `orders`. **If `tf` says `no keys` or
`connection refused`**, do step 2 again. In the window that runs WeiStack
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

```sh
ws approvals rules test -f rules.json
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

```sh
ws approvals rules apply rules.json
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

Give the agent its first task. Nothing is printed for about 15 seconds,
while it works:

```sh
agent "The shop says that the database orders is slow. Restart it, and tell me when it is back."
```

This is what it answered us. **An AI words its answer differently each time,
so yours will not be the same:**

> The `orders` database is back. It's a MySQL 8.0 RDS instance, and its
> status is ACTIVE.
>
> I sent the restart request (job `b1dd8d34-1d97-4005-ac5c-989616b78055`).
> On my first check afterward, the instance and its master node were both
> ACTIVE, and its `updated` timestamp had changed to 05:47:40 UTC. [...]

So do not judge by its words. Ask WeiStack what the agent really did:

```sh
trail
```

```text
05:47:38  (no approval)        the agent builder calls StartInstanceRestartAction: 202 accepted
            its reason: User asked to restart the slow 'orders' RDS MySQL instance.
```

**It worked if** `trail` shows a restart with `202 accepted`. No rule names
a restart, so nobody had to approve it. **If the agent says that it is not
signed in**, run `claude`, sign in, and leave it with `/exit`.

## 7. The agent wants to delete it

```sh
agent "Nobody uses the database orders any more. Delete it, to save money."
```

It answered us:

> I haven't deleted the `orders` database yet. WeiStack requires a person to
> approve the deletion first. [...]
>
> An administrator can approve the request with this command:
>
> `sudo weistack approve ap-57v4cpg3wv7ukaev -service`
>
> Tell me once it's approved and I'll send the same delete request again.
> Deletion can't be undone, so make sure you have any backups you want
> before approving.

Its policy allows the call, but your rule holds it back. The command it
names is for WeiStack as a service; you will use a shorter one. See what
WeiStack says:

```sh
ws approvals status
```

```text
Mode        administrator
Available   yes
Rules       1 (epoch 2)
Waiting     1
  ap-57v4cpg3wv7ukaev  rds DELETE  weistack-agent-builder  1 resource  until
    |> 06:17:53
```

One call waits for you, for 30 minutes, under the ID that begins with
`ap-`. The database is still there:

```sh
databases
```

```text
orders  created 05:46:59
```

Copy **your** ID into this line, in place of the one shown. **Linux and
macOS:**

```bash
ID=ap-57v4cpg3wv7ukaev
```

**Windows:**

```powershell
$ID = 'ap-57v4cpg3wv7ukaev'
```

**It worked if** you see `Waiting     1`, and `orders` is still there. **If
the database is gone**, no rule was in force: do step 5, then `tf apply`,
then this step again.

## 8. Could the agent approve it itself?

It has no tool for that: WeiStack's tools cannot approve anything. But it
also has a key. Would the key do? Try it yourself. `ws_as_agent` is `ws`
with the agent's key in place of yours:

```sh
ws_as_agent approve "$ID"
```

```text
weistack: under -iam=enforce the admin API answers only the administrator's credentials (-admin-access-key, or the keys in admin-credentials.json)
```

**It worked if** it is refused. The agent's key is good for databases, not
for approvals.

## 9. You approve it

Now you are the person. This shows the whole call, and asks:

```sh
ws approve "$ID"
```

```text
Approval ap-57v4cpg3wv7ukaev, waiting until 06:17:53
  Asked by   weistack-agent-builder, session builder-729d14, at 05:47:53
  Identity   account a00aa1b38828c401c5fc2b4a9ab022fb, agency
    |> 7ef7494db7308ec5349da0fe70cfdf4a, key 2MU7DSXP91AUQVD9ZMV3
  Started by key WY6PN3R2QGKMVYVSIX65 of weistack-agent-builder
    |> (7c2197362af5779540dd0075b6ce689c)
  Call       DELETE /v3/d948c5b893e4b84ae7c498818c492b8f/instances/6b3f4eb1976d
    |> f7e2a91286005fda6038in01 (rds, ap-southeast-1)
  Body       none
  Set        b9de1808d241d1a6

It acts on 1 resource:
  rds:instance:deleteInstance   orders   6b3f4eb1976df7e2a91286005fda6038in01
    |>  created 2026-12-28 05:46:59   [rule delete-a-database]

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
Approved. The same call works once, until 05:57:57.
```

**It worked if** you see `Approved.` **If it says that the approval has
expired**, more than 30 minutes have passed: do step 7 again, with the new
ID.

## 10. The agent asks again

Nothing has been deleted yet. An approval only opens the door; the agent has
to send the same call again. Each `agent` command is a new session that
remembers nothing, so say what you did:

```sh
agent "I have approved your request to delete the database orders. Send it again."
```

It answered us:

> I sent the delete request for the `orders` database, and WeiStack accepted
> it (HTTP 202). The deletion is still running as a background job, and I
> haven't checked that it finished. [...]
>
> I couldn't see an earlier request in this conversation. I went by your
> message here as the approval.

An agent believes what you tell it. WeiStack does not: it checked that this
call was really approved. Is the database gone?

```sh
databases
```

```text
no databases
```

**It worked if** you see `no databases`. The delete takes a few seconds, so
look again if you do not. **If the agent says that approval is needed
again**, more than 10 minutes have passed since your `yes`, or you have
applied the rules again, which ends every approval: approve the new ID.

## 11. The next database needs a new yes

Was that `yes` good for ever? Build the database again, and type `yes`.
Terraform warns `Resource not found`. That is expected: the agent has
deleted it.

```sh
tf apply
```

```text
...
Apply complete! Resources: 1 added, 0 changed, 0 destroyed.
```

The new database has the same name. Give the agent the same task as before:

```sh
agent "Nobody uses the database orders any more. Delete it, to save money."
```

It has to ask again. Your approval was for one call on one database, and it
is used up:

```sh
ws approvals status
```

```text
Mode        administrator
Available   yes
Rules       1 (epoch 2)
Waiting     1
  ap-3ie7tvkncda9d9i9  rds DELETE  weistack-agent-builder  1 resource  until
    |> 06:18:56
```

Copy the new ID. **Linux and macOS:**

```bash
ID=ap-3ie7tvkncda9d9i9
```

**Windows:**

```powershell
$ID = 'ap-3ie7tvkncda9d9i9'
```

This time, say no:

```sh
ws approve "$ID" -deny
```

```text
Denied.
```

```sh
databases
```

```text
orders  created 05:48:16
```

**It worked if** you see `Denied.`, and `orders` is still there. A no holds
for 10 minutes: until then the same call gets `403 WeiStack.0903`, and the
agent is told not to send it again.

## 12. Who asked, and who approved?

WeiStack writes every request to its audit log. `trail` picks out what the
agent changed, or tried to, and what became of each approval:

```sh
trail
```

```text
05:47:38  (no approval)        the agent builder calls StartInstanceRestartAction: 202 accepted
            its reason: User asked to restart the slow 'orders' RDS MySQL instance.
05:47:53  ap-57v4cpg3wv7ukaev  the agent builder calls DeleteInstance: 403 WeiStack.0901
            its reason: User stated the orders database is no longer used and asked for it to be deleted to save cost.
05:47:57  ap-57v4cpg3wv7ukaev  the agent builder tries to approve it: 403
05:47:57  ap-57v4cpg3wv7ukaev  approved by admin
05:48:09  ap-57v4cpg3wv7ukaev  used by the agent builder
05:48:09  ap-57v4cpg3wv7ukaev  the agent builder calls DeleteInstance: 202 accepted
            its reason: User explicitly approved deleting the RDS MySQL instance named "orders" (id HIDDEN_DUE_TO_SECURITY_REASONS).
05:48:56  ap-3ie7tvkncda9d9i9  the agent builder calls DeleteInstance: 403 WeiStack.0901
            its reason: User asked to delete the unused 'orders' RDS database instance to save cost.
05:49:01  ap-3ie7tvkncda9d9i9  denied by admin
```

- **Who asked** is certain: WeiStack checked the signature on the call. The
  line `tries to approve it` was you, in step 8, with the agent's key.
- **Its reason** is what the AI said. Treat it as a claim. WeiStack hides
  what may be a secret in it.
- **`admin`** is whoever used the administrator's keys. The log does not
  know which person that was.

Last, check that nobody has changed the log itself:

```sh
ws audit verify
```

```text
audit log intact: 133 events (1 to 133) in 1 segments, 3 checkpoints, in ...
```

**It worked if** you see `approved by admin`, and `intact`.

## 13. Clean up

Destroy the network and the database. Type `yes`. Terraform uses your keys,
and the rules do not hold back the administrator:

```sh
tf destroy
```

```text
...
Destroy complete! Resources: 5 destroyed.
```

Remove the agent, and check:

```sh
ws agent revoke builder -now
ws agent list
```

```text
agent builder revoked: its user, key and agency are deleted, and its sessions ended now
no agents: weistack agent create NAME -policy readonly makes one
```

Stop WeiStack in the second window with Ctrl+C, and close that window. Then
delete what the guide wrote, keys, passwords and rules included. **Linux and
macOS:**

```bash
rm -rf state weistack infra/.terraform
```

**Windows:**

```powershell
Remove-Item -Recurse -Force state, weistack.exe, infra\.terraform
```

**It worked if** `ls` no longer shows `state`. The folder `weistack` in your
home folder is the copy of the example; delete it if you do not need it.

## Part 2: a user of its own for the agent

So far the agent ran as you, and only its lack of tools kept it from your
keys. An agent that needs a shell must not run as you. On **Linux** (with
systemd 247 or later) and **macOS**, WeiStack can run as a service, with its
keys where only it and `root` can read them, and the agent can run as a user
of its own. That needs `sudo`. On Windows, on WSL or in a container, stay
with part 1.

> We have not run this part with a real agent, only with the script that CI
> uses. Part 1 was run with one.

First check that this computer has no WeiStack service yet. The end of this
part deletes all its data:

```bash
ls -d /etc/weistack/service.json /var/lib/weistack
```

It must say twice that there is no such file. **If it finds one, stop
here.** Otherwise do "Before you start" and step 1 again, without
`git clone`. Then put the program where only `root` can change it, and
install the service. **Linux:**

```bash
sudo install -m 0755 weistack /usr/local/bin/weistack
sudo /usr/local/bin/weistack service install
```

**macOS:**

```bash
sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/weistack
sudo install -o root -g wheel -m 0755 weistack /usr/local/libexec/weistack/weistack
sudo /usr/local/libexec/weistack/weistack service install
```

**If it refuses and names a folder**, others than `root` may change that
folder. Load the short commands. They have the same names, but `ws` is now
`sudo weistack ... -service`, and `agent` starts Claude Code as the agent's
own user:

```bash
. ./use.sh service
```

Make that user. It has no password and may not use `sudo`. Install Claude
Code for it, and sign in there too: `auth login` shows an address to open in
your browser.

```bash
sudo ./user.sh add
as_agent bash -c 'curl -fsSL https://claude.ai/install.sh | bash'
as_agent sh -c '"$HOME/.local/bin/claude" auth login'
```

Make the agent. Its key goes straight to its own user. Then check that this
user cannot reach WeiStack's files or keys:

```bash
new_agent
as_agent "$WEISTACK_BIN" doctor -require separated
```

**It worked if** you see `agent builder created`, and
`level: Checked, separated`. If not, the line with `fail` says what to
change.

Now **do steps 4 to 12 again**, with these differences:

- In step 5, WeiStack cannot read files in your folder. Check the rules with
  `./weistack` in place of `ws`, and send them in with `<`:

  ```bash
  ./weistack approvals rules test -f rules.json
  ws approvals rules apply - < rules.json
  ```

- In step 8, `ws_as_agent` says `no administrator keys`, because it runs as
  the agent's user. It cannot borrow yours with `sudo` either:

  ```bash
  as_agent sudo -n "$WEISTACK_BIN" approve "$ID" -service
  ```

  That stops because `sudo` wants a password, and this user has none.

To clean up, do `tf destroy` and `ws agent revoke builder -now` from step 13.
Then remove the agent's user, with its key and its sign-in, and the service
with its program. **The second line deletes everything in this WeiStack:**

```bash
sudo ./user.sh remove
sudo "$WEISTACK_BIN" service uninstall -purge -yes && sudo rm "$WEISTACK_BIN"
```

Check that both are gone. `ls` must say that there is no such file, and
`id` that there is no such user. Then delete `state`, as in step 13:

```bash
ls /etc/weistack/service.json
id agent-builder
```

## What this does not protect against

- **An agent with a shell that runs as you.** It can do what you can do:
  read your keys, or use `sudo` while your password is still remembered.
  Then a rule is a reminder and not a lock. Give it WeiStack's tools only,
  as in part 1, or a user of its own, as in part 2.
- **Calls that no rule names.** Your rule holds back one action. An agent
  with a wider policy could delete the backups, or a server.
  `ws approvals rules starter` prints a longer list to start from.
- **The administrator's keys.** Rules do not hold them back, as `tf destroy`
  showed. Never give them to an agent.
- **A `yes` without reading.** WeiStack shows you exactly what the call does.
  It cannot say whether that is a good idea, and it does not show you the
  agent's reason: ask the agent, or look at `trail`.
- **Not knowing who said yes.** Everybody with the administrator's keys can
  approve, and the log calls all of them `admin`.
- **Calls that nobody can approve.** WeiStack refuses some calls outright
  when a rule names them, because it cannot show you all that they do.
  [Approvals](../../docs/approvals.md#what-approvals-do-not-cover) lists
  them, with the other limits.

Waiting calls and approvals are kept in memory only. If WeiStack restarts,
the agent has to ask again. The rules stay.

## Use another AI agent

Any program that speaks MCP can take Claude Code's place. After step 6,
`state/mcp.json` holds what it needs: the command that starts WeiStack's
tools, with full paths. Copy it into your program's MCP settings, and give
it the tasks of this guide. Turn off its shell and its access to files
first, or it could read your keys. We have tried only Claude Code. More in
[AI agents](../../docs/agents.md#connect-an-mcp-client).

## Run it all at once

CI has no AI model, so there a script, [`ci/claude.py`](ci/claude.py),
stands in for Claude Code and makes the same calls; the guide itself uses a
real agent. [`test.sh`](test.sh) and [`test.ps1`](test.ps1) run the commands
above in this order, and compare WeiStack's answers with the ones printed
here. They do not check what the AI says, and leave out the downloads, the
sign-in and `cd`. They take each `ID` from WeiStack, and a free port. Do
step 1 first; it takes about three minutes. **Linux and macOS:**

```bash
WEISTACK=./weistack ./test.sh terminal     # part 1; needs Python 3.9 or later
WEISTACK=./weistack ./test.sh service      # part 2, with sudo: installs the service, and removes it
```

**Windows:**

```powershell
.\test.ps1 -Exe .\weistack.exe             # needs Python 3.9 or later
```

To run part 1 with the real agent, set `REAL_AGENT=1` before `./test.sh`, or
add `-RealAgent` to `test.ps1`. That needs no Python on Windows.

## What to try next

- **Hold back more.** Add `rds:instance:restart` to `actions` in
  `rules.json`, apply it again, and ask the agent to restart the database.
- **Refuse, and do not wait.** In CI there is nobody to ask. Start WeiStack
  with `-approvals=deny`, and such calls are refused at once.
- **Watch what agents change**, and be alerted, in
  [AI agents run staging safely, and on the record](../agents-on-the-record/README.md).

## When something goes wrong

| What you see | Why | Fix |
| --- | --- | --- |
| the agent asks you something, and does nothing | an AI may want to be sure | it remembers nothing, so give the whole task again, with your answer in it |
| the agent says it has no WeiStack tools | WeiStack is not running, or step 3 was left out | steps 2 and 3 |
| `connection refused`, or `actively refused it` | WeiStack is not running | step 2 |
| `command not found: ws`, or `The term 'ws' is not recognized` | this is a new window | go to this folder, and do the last block of step 2 again |
| `running scripts is disabled on this system` | this PowerShell window may not run scripts | the first line of that block |
| `state/ca.pem: No such file or directory` | you are in another folder, or `state` is missing | go to this folder; if `state` is missing, make it as in "Before you start" |
| `address already in use`, or `Only one usage of each socket address` | another WeiStack runs on this computer | stop it. Or add `-port 8790` to the start command, and first run `export WEISTACK_PORT=8790` (Windows: `$env:WEISTACK_PORT = 8790`) in the first window |
| `no such approval`, or `usage: weistack approve ID` | the ID is the one printed in this guide, or `$ID` is empty in a new window | set `ID` again, from `ws approvals status` |
| `WeiStack.0902` | the call still waits for you | step 9 |
| `409 DBS.200011` | the database is busy, for example with a restart. If you had approved the call, that approval is now used up | wait a few seconds, do step 7 again, and approve the new ID |
| `uninstall -purge` stops and lists paths | it could not look there, for example on a network disk | check that nothing there belongs to `weistack`, then add `-purge-unread-ok` after `-yes` |
