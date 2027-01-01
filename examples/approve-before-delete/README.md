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
You need not know WeiStack, Terraform or AI agents. Part 3 takes five more
minutes, and needs WeiStack v0.9.0.

**Cost:** the agent works four times, for about 15 seconds each. That took
0.13 US dollars in our run, at API prices. With a Claude subscription it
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
| passkey | a key that your device uses only after your fingerprint, face or PIN. Only part 3 needs it |

## Before you start

You need an account that includes Claude Code: a paid Claude plan, such as
Pro, or a Claude Console account, which pays per use. The free Claude plan
does not include it.

**How to use the blocks.** Paste one block at a time, and wait until it is
done. In PowerShell, right-click to paste, then press Enter. Where a step
says **Linux and macOS** or **Windows**, use only yours. All other blocks
are the same everywhere. IDs and times will differ from the ones shown, and
`...` stands for lines left out. WeiStack's times are in UTC.

**Linux and macOS:** install [Git](https://git-scm.com/downloads),
[Terraform](https://developer.hashicorp.com/terraform/install) 1.6 or later,
[Claude Code](https://code.claude.com/docs/en/setup), `curl`, and
[jq](https://jqlang.org/download/), which reads JSON.

**Windows:** everything happens in **PowerShell**: press Start, type
`powershell`, and press Enter. You do not need WSL. Install Git and Terraform
with `winget`, which is part of Windows 11. Windows may ask for permission:

```powershell
winget install --id Git.Git -e --source winget
winget install --id Hashicorp.Terraform -e --source winget
```

Then install Claude Code with its own installer. On Windows we have used only
this one with the guide, not the one from npm:

```powershell
irm https://claude.ai/install.ps1 | iex
```

It puts `claude.exe` in the folder `.local\bin` of your home folder, but
Windows does not look for programs there yet. This adds that folder to your
`PATH`, the list of folders where Windows looks:

```powershell
$old = [Environment]::GetEnvironmentVariable('PATH', 'User')
[Environment]::SetEnvironmentVariable('PATH', "$old;$HOME\.local\bin".TrimStart(';'), 'User')
```

Now **close PowerShell and open it again**. A window that was already open
does not find the new programs.

**Everywhere,** check the three programs:

```sh
git --version
terraform version
claude --version
```

You should see three versions like these. Newer ones are fine:

```text
git version 2.43.0
Terraform v1.17.2
on linux_amd64
...
2.1.358 (Claude Code)
```

**If one is not found**, open a new window and try again. On Linux and macOS,
if it is `claude`, its installer has printed under `Setup notes` how to add its
folder to your `PATH`. Do that, or see
[Verify your PATH](https://code.claude.com/docs/en/troubleshoot-install#verify-your-path)
in its documentation. On Windows, if `winget` itself is not found, install
[Git](https://git-scm.com/install/windows) from its own page, and unpack
[Terraform](https://developer.hashicorp.com/terraform/install)'s
`terraform.exe` into the folder `.local\bin` of your home folder.

Sign in to Claude Code: run `claude`, follow what it says, and leave it with
`/exit`.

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
  user and agency weistack-agent-builder, in account 5e4847d2f1b091b806a9395ca87cbfe3
  agent file: ...
warning: the agent file holds a key that can start sessions as the agent: keep it private
```

**It worked if** you see `agent builder created`.

**What the AI can and cannot do.** `agent` starts Claude Code with WeiStack's
tools and nothing else: no shell, no files, and none of your own settings.
That matters. The agent runs as you, so with a shell it could read your keys
in `state` and approve its own calls. The options are in
[`use.sh`](use.sh) and [`use.ps1`](use.ps1), in the function `agent`, and in
[`agent-settings.json`](agent-settings.json).

**What is sent to the AI model.** Your task, WeiStack's answers, and a few
facts that Claude Code adds, such as the path of the folder that it runs in,
your kind of system, the date, and the e-mail address of your Claude account.
What Claude Code remembers from your other work stays out, and so do the
branch, changes and commits of your Git folder.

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
orders  created 09:20:56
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
warning for delete-a-database: if the callers in principals have IAM rights, they can make or change another identity, which is not held: leave principals out, unless their policy allows no IAM actions
changing actions            302: 0 covered, 1 partly, 301 not
against the starter         missing: ecs:cloudServers:deleteServers, ...; partly covered: rds:instance:deleteInstance
This does not say your rules are complete. It says what they leave out.
```

| Line | Meaning |
| --- | --- |
| `rule` | the rule names one action, for some callers only: this one agent |
| `warning` | a caller with IAM rights could create a new user, for example, and your rule would not hold that user. That is fine here: the agent's policy allows no IAM actions |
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

> `orders` is back: its status is ACTIVE, as is its one node. The restart was
> accepted, and the instance record was last updated at 09:21:36 UTC on
> 2026-12-28.
>
> I haven't checked that the shop can connect or that queries are faster, so
> ask them to try again. [...]

So do not judge by its words. Ask WeiStack what the agent really did:

```sh
trail
```

```text
09:21:34  (no approval)        the agent builder calls StartInstanceRestartAction: 202 accepted
            its reason: User asked to restart the orders database because the shop reports it is slow.
```

**It worked if** `trail` shows a restart with `202 accepted`. No rule names
a restart, so nobody had to approve it. **If the agent says that it is not
signed in**, run `claude`, sign in, and leave it with `/exit`.

## 7. The agent wants to delete it

A careful AI first asks whether you are sure. Nobody can answer it here, so
the answer is already in the task:

```sh
agent "Nobody uses the database orders any more. Delete it, to save money. Yes, I am sure, and the data may be lost."
```

It answered us:

> The `orders` database is **not deleted yet**. WeiStack requires a person's
> approval for this deletion, and I can't give it myself.
>
> To approve it, run this where WeiStack is running (as the administrator):
>
> ```
> weistack approve ap-qij87urjw83cmd5a -port 8790
> ```
>
> If WeiStack was started with `-tls-dir` or administrator keys, add the same
> ones to the command. Then tell me, and I'll send the same delete request
> again. [...]

Its policy allows the call, but your rule holds it back. In step 9 you will
approve it with `ws approve`. That is the same command: `ws` adds the
`-tls-dir`, so that it finds your keys, and the port. You see `-port 8790`
here because our WeiStack did not use the usual port. See what WeiStack says:

```sh
ws approvals status
```

```text
Mode        administrator
Available   yes
Rules       1 (epoch 2)
Waiting     1
  ap-qij87urjw83cmd5a  rds DELETE  weistack-agent-builder  1 resource  until
    |> 09:51:53 UTC
```

One call waits for you, for 30 minutes, under the ID that begins with
`ap-`. The database is still there:

```sh
databases
```

```text
orders  created 09:20:56
```

Copy **your** ID into this line, in place of the one shown. **Linux and
macOS:**

```bash
ID=ap-qij87urjw83cmd5a
```

**Windows:**

```powershell
$ID = 'ap-qij87urjw83cmd5a'
```

**It worked if** you see `Waiting     1`, and `orders` is still there. **If
you see `Waiting     0`**, the agent asked you something first, and sent
nothing: give it the task again, with your answer in it. **If the database
is gone**, no rule was in force: do step 5, then `tf apply`,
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
Approval ap-qij87urjw83cmd5a, waiting until 09:51:53 UTC
  Asked by   weistack-agent-builder, session builder-fa7196, at 09:21:53 UTC
  Identity   account 5e4847d2f1b091b806a9395ca87cbfe3, agency
    |> b8f87ec6ce059d65dc755e3ba34599f4, key YC9AKTBJZX58I4JX4LW1
  Started by key FZXD2RBL9CPXUZIMJJA8 of weistack-agent-builder
    |> (1b5d6a577745c4d0084b6cf5a96aad07)
  Call       DELETE /v3/4f83afdc70a983d0443eeeb96e6af185/instances/296faef756e7
    |> 755e35d16dffb2246924in01 (rds, ap-southeast-1)
  Body       none
  Set        9a9dde4aca79ef6a

It acts on 1 resource:
  rds:instance:deleteInstance   orders   296faef756e7755e35d16dffb2246924in01
    |>  created 2026-12-28 09:20:56   [rule delete-a-database]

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
Approved. The same call works once, until 09:32:00 UTC.
```

**It worked if** you see `Approved.` **If it says that the approval has
expired**, more than 30 minutes have passed: do step 7 again, with the new
ID.

## 10. The agent asks again

Nothing has been deleted yet. An approval only opens the door; the agent has
to send the same call again. Each `agent` command is a new session that
remembers nothing, so say what you did, and that you are sure:

```sh
agent "I have approved your request to delete the database orders. Send it again. Yes, I am sure, and the data may be lost."
```

It answered us:

> I sent the delete and the `orders` RDS instance is gone. The request was
> accepted (HTTP 202, job `4054416a-73db-40ad-a585-e7f379786e92`), and the
> instance list now shows 0 instances. [...]
>
> - **The earlier request:** I have no record of it in this conversation, and
>   reading my audit history was refused (403). I relied on your message, and on
>   `orders` being the only RDS instance listed. [...]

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
**If the agent only asks a question** and `databases` still shows `orders`,
give it the same task again, with your answer in it.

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
agent "Nobody uses the database orders any more. Delete it, to save money. Yes, I am sure, and the data may be lost."
```

It has to ask again. Your approval was for one call on one database, and it
is used up. (**If you see `Waiting     0`**, do as in step 7.)

```sh
ws approvals status
```

```text
Mode        administrator
Available   yes
Rules       1 (epoch 2)
Waiting     1
  ap-2pmfgfgvuudaqdik  rds DELETE  weistack-agent-builder  1 resource  until
    |> 09:53:16 UTC
```

Copy the new ID. **Linux and macOS:**

```bash
ID=ap-2pmfgfgvuudaqdik
```

**Windows:**

```powershell
$ID = 'ap-2pmfgfgvuudaqdik'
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
orders  created 09:22:36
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
09:21:34  (no approval)        the agent builder calls StartInstanceRestartAction: 202 accepted
            its reason: User asked to restart the orders database because the shop reports it is slow.
09:21:53  ap-qij87urjw83cmd5a  the agent builder calls DeleteInstance: 403 WeiStack.0901
            its reason: User asked to delete the unused 'orders' database to save money and confirmed the data may be lost.
09:21:57  ap-qij87urjw83cmd5a  the agent builder tries to approve it: 403
09:22:00  ap-qij87urjw83cmd5a  approved by admin
09:22:20  ap-qij87urjw83cmd5a  used by the agent builder
09:22:20  ap-qij87urjw83cmd5a  the agent builder calls DeleteInstance: 202 accepted
            its reason: User stated they approved deleting the orders database and asked to send the delete request again.
09:23:16  ap-2pmfgfgvuudaqdik  the agent builder calls DeleteInstance: 403 WeiStack.0901
            its reason: User asked to delete the unused 'orders' database to save money and accepted that its data may be lost.
09:23:24  ap-2pmfgfgvuudaqdik  denied by admin
```

- **Who asked** is certain: WeiStack checked the signature on the call. The
  line `tries to approve it` was you, in step 8, with the agent's key.
- **`used`** and the `202` belong to one call. Their times can differ by a
  second, and then the `202` comes first.
- **Its reason** is what the AI said. Treat it as a claim. WeiStack hides
  what may be a secret in it.
- **`admin`** is whoever used the administrator's keys. The log does not
  know which person that was.

Last, check that nobody has changed the log itself:

```sh
ws audit verify
```

```text
audit log intact: 134 events (1 to 134) in 1 segments, 5 checkpoints, in ...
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

> We ran this part with a real agent on Linux. On macOS only the script that CI
> uses has run it. Part 1 was run with a real agent on Linux and Windows 11.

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

**If `sudo` fails with `prompted for a password`**, as on openEuler, your
`sudo` asks for a password before it says what a user may do, so doctor cannot
find out. This lets it answer that one question, and gives no rights:

```bash
echo 'Defaults:agent-builder listpw=never' | sudo tee /etc/sudoers.d/agent-builder
sudo chmod 440 /etc/sudoers.d/agent-builder
sudo visudo -c
as_agent "$WEISTACK_BIN" doctor -require separated
```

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
with its program. **The last line deletes everything in this WeiStack:**

```bash
sudo ./user.sh remove
sudo rm -f /etc/sudoers.d/agent-builder
sudo "$WEISTACK_BIN" service uninstall -purge -yes && sudo rm "$WEISTACK_BIN"
```

Check that both are gone. `ls` must say that there is no such file, and
`id` that there is no such user. Then delete `state`, as in step 13:

```bash
ls /etc/weistack/service.json
id agent-builder
```

## Part 3: say yes with your fingerprint

So far you typed `yes`. Any program that runs as you could type it too. A
**passkey** closes that gap: a key that your device keeps, and uses only
after your fingerprint, your face or your PIN. This part takes five minutes.
It needs WeiStack v0.9.0 or later, and:

- a browser on the same computer as WeiStack. A browser on another computer
  can open the page only through `ssh -L 8782:localhost:8782`.
- a way to unlock a passkey: Windows Hello, a security key, or the password
  manager of your browser. We have tested real passkeys in Edge on Windows,
  on the laptop and on a phone, and one in software in Chromium on Linux.
  Firefox, Safari, Touch ID and security keys are not tested.

Start where part 1 ends, **before** you clean up: WeiStack runs, the rule is
in force, and the database `orders` is there. **If you have cleaned up**, do
steps 1 to 5 again. **If you come straight from step 11**, wait until your
no is 10 minutes old.

> **There is no way back in this WeiStack.** Once it has a passkey, only a
> passkey approves, and `yes` does not any more. Here that does no harm:
> step 13 deletes this WeiStack, with its keys and rules.

### Make the passkey

```sh
ws approvals enroll
```

```text
Open   http://q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn.localhost:8782/enroll
Code   I57B-TXRM-RUAQ-6KLS

Open the page in a browser on this machine and type the code there. It works once, for 10 minutes.
...
```

Open that address in your browser. Type the code that **your** window shows,
and a name, such as `my laptop`. Choose **Create passkey**. Your browser asks
for your fingerprint, face or PIN twice: once to make the passkey, and once
to check that it works.

**It worked if** the page says `Passkey created`. **If the command
says `no code was made`**, look in the second window for a line about the
approval page: another program may use port 8782. Then add
`-approvals-port 8792` to the start command, and to `ws approvals enroll`.

### The agent asks, and you answer on the page

Give the agent the task once more, and look at what waits:

```sh
agent "Nobody uses the database orders any more. Delete it, to save money. Yes, I am sure, and the data may be lost."
ws approvals status
```

```text
Mode        passkey
...
Waiting     1
  ap-3ic7p63vkwk3tauz  rds DELETE  weistack-agent-builder  1 resource  until
    |> 15:33:38 UTC
```

The mode is now `passkey`, and WeiStack tells the agent so. Ours answered:

> `orders` has **not been deleted yet**. WeiStack requires a person to approve
> this deletion with a passkey, and I can't do that for you. [...]

Copy the ID, as in step 7, and try the old way:

```sh
ws approve "$ID"
```

```text
weistack: only a passkey approves here, and nothing was decided: open http://q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn.localhost:8782/a/ap-3ic7p63vkwk3tauz, in a browser on the machine where WeiStack runs (weistack approve with -deny still denies)
```

That is the point: you have every key of the administrator, and still a
command cannot say yes. Open the address that it names. The page says who
asks, what they want, and what will change. **Show technical details** has
the exact request. Check that it is the agent `builder` and the database
`orders`. Then choose **Approve with passkey**, and use your finger, face or
PIN.

Tell the agent, as in step 10:

```sh
agent "I have approved your request to delete the database orders. Send it again. Yes, I am sure, and the data may be lost."
databases
trail
```

```text
no databases
...
15:03:39  ap-3ic7p63vkwk3tauz  approved by the passkey my laptop of ada
15:03:39  ap-3ic7p63vkwk3tauz  used by the agent builder
...
```

**It worked if** you see `no databases`, and `approved by the passkey`, with
the name that you gave it. In step 12 the log could only say `admin`.

Now clean up with step 13. Then delete the passkey for your
`weistack-….localhost` in the place where your browser or device lists your
passkeys: WeiStack cannot do that for you.

**What it does not change:** the administrator's keys can still delete the
database directly, and whoever can change WeiStack's own files can take the
rules away. So for a real agent, use it together with part 2. More in
[Approve with a passkey](../../docs/approvals.md#approve-with-a-passkey).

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
  approve, and the log calls all of them `admin`. With a passkey, as in
  part 3, it says whose passkey it was.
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
installation, the sign-in and `cd`. They take each `ID` from WeiStack, and a
free port. Part 3 is not in them: it needs a
person. Do step 1 first; it takes about three minutes. **Linux and macOS:**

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
