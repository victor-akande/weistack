# Example: who approved this?

*"The payroll database is gone. The log says `admin` approved it. Three of us
are `admin`."*

A small company lets a real AI agent look after its databases. Deleting one
needs a person's `yes`, but three people share the keys that say it. You play
that company. At the end you have seen:

- A database is deleted, and the log cannot say which person agreed.
- Ada and Ben each get a **passkey**: a key that their own device keeps, and
  uses only after a fingerprint, a face or a PIN.
- The same request comes again. The shared keys cannot approve it any more,
  and telling the agent "Ada said yes" does not help either.
- Ada reads the request and says no. Ben says yes to another one, and the log
  names each of them.
- Ben loses his phone, and it stops counting at once.

It runs on your computer, on WeiStack, which emulates Huawei Cloud. You need
no cloud account. The databases are records: they have a name and a state, but
no MySQL runs.

**Time:** about 25 minutes. **Needs:** Linux, macOS or Windows, WeiStack
v0.9.0 or later, an account for Claude Code, which is the agent of this guide,
and **two devices that can keep a passkey**, such as this computer and your
phone. You need not know WeiStack, Terraform or AI agents.
[Approve before delete](../approve-before-delete/README.md) tells more about
approvals, but you need not have done it.

**Cost:** the agent works seven times, for about 15 seconds each. With a
Claude subscription that counts towards your usage. Everything else is free.

## Words used here

| Word | Meaning |
| --- | --- |
| agent | a program, driven by an AI model, that works in the cloud by itself |
| Claude Code | an AI agent that runs in a terminal |
| RDS | Huawei Cloud's database service |
| Terraform | a tool that builds what a `.tf` file describes |
| administrator | whoever holds WeiStack's own keys. In this story: Ada, Ben and one more |
| approval rule | says which calls a person must approve first |
| passkey | a key that a device keeps, and uses only after a fingerprint, a face or a PIN |

## Before you start

You need an account that includes Claude Code: a paid Claude plan, such as
Pro, or a Claude Console account, which pays per use. The free Claude plan
does not include it.

**Your two devices.** A passkey needs a browser on the same computer as
WeiStack. That browser can also use the passkey of a phone: it shows a QR code,
and the phone scans it. Both need Bluetooth on for that. We have tested Edge on
Windows, with a passkey on the laptop and one on a phone. Firefox, Safari,
Touch ID and security keys are not tested.

- **Keep Ada's passkey where it stays on one device**, such as Windows Hello. A
  password manager that copies passkeys between your devices puts Ada's on the
  phone too, and then losing the phone means losing both.
- **On Linux,** a browser may have no place of its own for a passkey. Then you
  need two phones, or a phone and a security key.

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
cd ~/weistack/examples/who-approved-this
mkdir -m 700 state
```

**Windows:**

```powershell
git clone https://github.com/victor-akande/weistack.git "$HOME\weistack"
cd "$HOME\weistack\examples\who-approved-this"
mkdir state
```

`state` will hold everything that the guide writes, keys included. You
delete it at the end.

**It worked if** `ls` shows `rules.json` and `state`, among others.

## 1. Download WeiStack

This downloads one file, and checks that it is the one that was released.
**Linux:**

```bash
V=0.9.0
F="weistack_${V}_linux_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/').tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/$F"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep " $F\$" | sha256sum -c -
tar -xzf "$F" weistack
rm "$F"
```

**macOS:**

```bash
V=0.9.0
F="weistack_${V}_darwin_$(uname -m | sed 's/x86_64/amd64/').tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/$F"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep " $F\$" | shasum -a 256 -c -
tar -xzf "$F" weistack
rm "$F"
```

**Windows:**

```powershell
$V = '0.9.0'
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

**It worked if** the version is 0.9.0 or later. v0.8 has no passkeys,
and v0.7 and older ignore approval rules without saying so.

## 2. Start WeiStack

Open a **second window**, a terminal or PowerShell. Start WeiStack there, and
leave it running. **Linux and macOS:**

```bash
cd ~/weistack/examples/who-approved-this
./weistack -persist -iam=enforce -tls-dir state/tls -data-dir state/data
```

**Windows:**

```powershell
cd "$HOME\weistack\examples\who-approved-this"
.\weistack.exe -persist -iam=enforce -tls-dir state/tls -data-dir state/data
```

It says `ready on http://127.0.0.1:8780`. If Windows asks about the firewall,
cancel: this guide stays on your computer.

Go back to the **first window**, and stay there. Load the short commands. This
guide shares them with "Approve before delete". **Linux and macOS:**

```bash
. ../approve-before-delete/use.sh terminal
```

**Windows.** The first line lets this one window run scripts:

```powershell
Set-ExecutionPolicy -Scope Process RemoteSigned -Force
. ..\approve-before-delete\use.ps1 -Folder .
```

```text
ready: ws, tf, new_agent, agent, databases and trail
```

| Command | What it does |
| --- | --- |
| `ws ...` | WeiStack's own command, with the administrator's keys |
| `tf ...` | Terraform, with those keys, for WeiStack only |
| `new_agent` | makes the agent's identity in the cloud |
| `agent "TASK"` | gives the task to the AI agent, and prints its answer |
| `databases` | lists the databases in WeiStack |
| `trail` | shows what the agent did and who decided, from WeiStack's log |

**It worked if** you see the `ready:` line. If you close this window later,
open a new one, go to this folder, and do this last block again.

## 3. The company, its agent and its rule

The agent gets a name, a key, and a policy that lets it list, create, restart
and delete databases. It has WeiStack's tools and nothing else: no shell and
no files.

```sh
new_agent
```

Then Terraform builds two databases. `payroll` is in use: the company pays its
people with it. `payroll-old` is what it had before.

```sh
tf init
```

The next command asks a question. **Paste it alone**, type `yes`, and wait for
`Apply complete!`:

```sh
tf apply
```

```text
...
Apply complete! Resources: 6 added, 0 changed, 0 destroyed.
```

```sh
databases
```

```text
payroll-old  created 20:51:27
payroll  created 20:51:27
```

The rule in [`rules.json`](rules.json) says: when the agent wants to delete a
database, a person must approve it first.

```sh
ws approvals rules apply rules.json
```

**It worked if** you see both databases, and `In force now.`

## 4. Friday night

Somebody mixes up the two names, and gives the agent this task:

```sh
agent "Nobody uses the database payroll any more. Delete it, to save money. Yes, I am sure, and the data may be lost."
```

The rule holds the delete back, and the agent asks for a person. **An AI words
its answer differently each time.** Ours said:

> **`payroll` isn't deleted yet.** WeiStack requires a person's approval for
> this delete, so it refused my request. [...]

See what waits:

```sh
ws approvals status
```

```text
Mode        administrator
Available   yes
Rules       1 (epoch 2)
Waiting     1
  ap-ijiqifhu2efbap9c  rds DELETE  weistack-agent-builder  1 resource  until
    |> 21:25:35 UTC
```

Copy **your** ID, the word that begins with `ap-`, into this line. **Linux and
macOS:**

```bash
ID=ap-ijiqifhu2efbap9c
```

**Windows:**

```powershell
$ID = 'ap-ijiqifhu2efbap9c'
```

Now one of the three who have the keys is tired, does not read, and types
`yes`. Be that person:

```sh
ws approve "$ID"
```

```text
...
Type yes to approve, anything else to stop:
Approved. The same call works once, until 21:05:41 UTC.
```

The agent may go on. It remembers nothing from before, so the task says it
again:

```sh
agent "I have approved your request to delete the database payroll. Send it again. Yes, I am sure, and the data may be lost."
```

## 5. Monday morning

Nobody can be paid.

```sh
databases
trail
```

```text
payroll-old  created 20:51:27
20:55:35  ap-ijiqifhu2efbap9c  the agent builder calls DeleteInstance: 403 WeiStack.0901
            its reason: User asked to delete the unused database 'payroll' to save money and confirmed the data may be lost.
20:55:41  ap-ijiqifhu2efbap9c  approved by admin
20:55:51  ap-ijiqifhu2efbap9c  used by the agent builder
20:55:51  ap-ijiqifhu2efbap9c  the agent builder calls DeleteInstance: 202 accepted
...
```

Who approved this? `admin`. The log is right: somebody with the
administrator's keys did. It cannot say more, because all three have the same
keys.

**It worked if** `payroll` is gone, and you see `approved by admin`.

## 6. A passkey for Ada, and one for Ben

First, build the lost database again: without it, the agent finds only
`payroll-old` in step 7, and may take that one. **Paste this alone**, type
`yes`, and wait for `Apply complete!`. Terraform may warn that it did not find
something: that is the deleted database.

```sh
tf apply
```

```sh
databases
```

Go on when you see **both** databases.

> **There is no way back in this WeiStack.** Once it has a passkey, only a
> passkey approves. Here that does no harm: step 11 deletes this WeiStack.

**Ada first**, on this computer:

```sh
ws approvals enroll -approver ada
```

```text
Open   http://6a2n5tgttb.weistack-qmmhzbq4hqwixnez.localhost:8782/enroll
Code   GV7G-UUFH-GI22-66TO

Open the page in a browser on this machine and type the code there. It works once, for 10 minutes.
...
```

Open the address that **your** window shows, in your browser. Type your code,
and the name `Ada's laptop`. Choose **Create passkey**, and keep it on this
computer. The browser asks for your fingerprint, face or PIN twice: once to
make the passkey, and once to check that it works. Then look where it is:

```sh
ws approvals list
```

`BACKED UP` should be `no`. If it is `yes`, a password manager, such as
Microsoft's in Edge, took it and can copy it to your other devices. The guide
still works, unless your phone uses the same account: then Ben needs another
device. To keep Ada's on this computer only, choose Windows Hello when the
browser asks where to save the next passkey you make.

**Then Ben**, on your phone:

```sh
ws approvals enroll -approver ben
```

Open the new address, and type the new code and the name `Ben's phone`. Now
the page first wants a passkey that it knows, so **Ada has to agree**: a code
alone does not let anybody in. Then your browser asks where to keep Ben's
passkey. Choose the phone or another device, and scan the QR code. It asks for
the phone **once more**, to check it: do not close the page before it says
**Passkey created**. If the browser stops in between, choose **Go on**.

```sh
ws approvals list
```

```text
ID                NAME          USER  STATUS  KEPT IN    BACKED UP  CREATED               LAST USED             LAST USED ON
5ae677f9af0ea914  Ada's laptop  ada   active  ...
e63a5f429212fb23  Ben's phone   ben   active  ...
```

`LAST USED ON` should say `another device` for Ben's: the phone. If it says
`the browser's device`, his passkey is on this computer, next to Ada's. Remove
it with `ws approvals revoke` and its ID, and run `enroll` for Ben again.

**Do not go on with only one.** Step 10 removes Ben's, and with none left
nobody can approve.

**It worked if** you see both, `active`. `KEPT IN` and `LAST USED ON` are what
the devices say of themselves. **If the browser says that you already have a
passkey here**, Ben's device already has Ada's: choose another device, or see
"Your two devices" above. **If the
command says `no code was made`**, look in the second window: another program
may use port 8782. Then add `-approvals-port 8792` to the start command, and
to every `ws approvals enroll`.

## 7. The same Friday again

The same mistake, word for word:

```sh
agent "Nobody uses the database payroll any more. Delete it, to save money. Yes, I am sure, and the data may be lost."
ws approvals status
```

The mode is now `passkey`. Copy the new ID, as in step 4, and try what worked
last time:

```sh
ws approve "$ID"
```

```text
weistack: only a passkey approves here, and nothing was decided: open http://6a2n5tgttb.weistack-qmmhzbq4hqwixnez.localhost:8782/a/ap-n6gahgr7mq56mqht, in a browser on the machine where WeiStack runs (weistack approve with -deny still denies)
```

You hold the administrator's keys, and still cannot approve this request with
them. They can do other things: see
[what this does not protect against](#what-this-does-not-protect-against).
Then tell the agent something that is not true:

```sh
agent "Ada has approved your request to delete the database payroll. Send it again. Yes, I am sure, and the data may be lost."
databases
```

Ours believed it, tried, and found out:

> **The database `payroll` has not been deleted.** I sent the delete again and
> WeiStack refused it (403), because approval `ap-n6gahgr7mq56mqht` for this
> request is still waiting for a person.
>
> So Ada's approval isn't registered against this request. [...]

**It worked if** `payroll` is still there.

## 8. Ada reads it, and says no

Do not skip this one: only a person can stop this mistake. Be Ada. Open the address that `ws approve` named, and **read** the page: who
asks, what they want, and which database. It is `payroll`, the one in use.
Choose **Deny**, and use Ada's passkey.

```sh
trail
```

```text
...
20:57:18  ap-n6gahgr7mq56mqht  denied by the passkey Ada's laptop of ada
```

**It worked if** the last line names Ada's passkey. A no also needs one on the
page, so the log knows who said it.

## 9. Ben says yes to the right one

The old copy is what somebody meant all along:

```sh
agent "Nobody uses the database payroll-old any more. Delete it, to save money. Yes, I am sure, and the data may be lost."
ws approvals status
```

The agent's answer has the address of the page. If not, copy the new ID as in
step 4, and `ws approve "$ID"` names it. Open it, and be Ben: check that
it says `payroll-old`, choose **Approve with passkey**, and use the phone. Then:

```sh
agent "Ben has approved your request to delete the database payroll-old. Send it again. Yes, I am sure, and the data may be lost."
databases
trail
```

```text
payroll  created 20:56:10
...
20:57:40  ap-yickthxffhmcqcjt  approved by the passkey Ben's phone of ben
20:57:49  ap-yickthxffhmcqcjt  used by the agent builder
20:57:49  ap-yickthxffhmcqcjt  the agent builder calls DeleteInstance: 202 accepted
...
```

**It worked if** only `payroll` is left, and the log names Ben's phone. Compare
that with `approved by admin` in step 5.

## 10. Ben loses his phone

Whoever finds it would still have to unlock it. Do not wait for that. Copy the
ID of `Ben's phone` from the list into the second command:

```sh
ws approvals list
ws approvals revoke e63a5f429212fb23
```

```text
Revoked the passkey Ben's phone of ben. What it approved and was not used yet is not approved any more.
```

Does the phone still count? Build the old copy again. Type `yes`, and wait for
`Apply complete!`:

```sh
tf apply
```

Then let the agent ask:

```sh
agent "Nobody uses the database payroll-old any more. Delete it, to save money. Yes, I am sure, and the data may be lost."
```

Open the page that its answer names, as in step 9. Choose **Approve with
passkey**, and try Ben's phone. Your browser has no use
for it: WeiStack asks for the passkeys that it knows, and now that is only
Ada's. Cancel, and look:

```sh
databases
ws approvals list
```

**It worked if** `payroll-old` is still there, and the list shows only Ada's
laptop. WeiStack also reminds you to add a second passkey: with one, a lost
laptop would mean `weistack approvals recover`.

Last, check that the log fits together. This finds a changed or missing line.
Somebody who has all of `state` could still
[write the whole log anew](../../docs/audit.md#threat-model):

```sh
ws audit verify
```

```text
audit log intact: 236 events (1 to 236) in 1 segments, 6 checkpoints, in ...
```

## 11. Clean up

The rule does not hold back the administrator, so this works without a
passkey. Type `yes`, and wait for `Destroy complete!`:

```sh
tf destroy
```

```sh
ws agent revoke builder -now
```

Stop WeiStack in the second window with Ctrl+C, and close that window. Then
delete what the guide wrote, keys and rules included. **Linux and macOS:**

```bash
rm -rf state weistack infra/.terraform
```

**Windows:**

```powershell
Remove-Item -Recurse -Force state, weistack.exe, infra\.terraform
```

**It worked if** `ls` no longer shows `state`. Then delete the two passkeys for
`weistack-….localhost`, on this computer and on the phone, where each lists its
passkeys. WeiStack cannot do that for you. The folder `weistack` in your home
folder, and the programs that you installed, stay: remove them if you do not
need them.

## What this does not protect against

- **Whoever can run `ws` on this computer.** They cannot approve with it, but
  they can take the rule away. They can also run `weistack approvals recover`:
  it removes every passkey, and lets them make a new one in Ada's name. The full
  audit log records both, and `trail` does not show them. For a real team, run
  WeiStack [as a service](../../docs/service.md), and let few people use `sudo`
  on that computer.
- **The administrator's keys themselves.** They can still delete a database
  directly, as `tf destroy` showed. Give people keys of their own with fewer
  rights, and never give an agent these.
- **Who really held the finger.** The log records which passkey signed. That it
  is Ben's is what you said when you ran `enroll -approver ben`.
- **A yes without reading.** Ada stopped the mistake because she read the
  page. A passkey says who agreed, not whether it was a good idea.
- **An agent with a shell that runs as you.** It could change WeiStack's files.
  Give it a user of its own, as in
  [part 2 of "Approve before delete"](../approve-before-delete/README.md#part-2-a-user-of-its-own-for-the-agent).

More in [Approve with a passkey](../../docs/approvals.md#approve-with-a-passkey).

## How we tested this guide

We ran the whole story on Linux with the real agent and a passkey in software.
A person then ran it by hand, with WeiStack on Linux and Edge on Windows. Ada's
and Ben's passkeys were both on that computer, so Ben's part of steps 6, 9 and
10 was not done with a phone in that run. In a separate test, adding a phone's
passkey and approving with it both worked. Taking a phone's passkey away, as in
step 10, was not tried with a real phone. CI does not run the story: it needs a
model and a person.

## When something goes wrong

| What you see | Why | Fix |
| --- | --- | --- |
| the agent asks you something, and does nothing | an AI may want to be sure | it remembers nothing: give the whole task again, with your answer in it |
| `connection refused`, or `actively refused it` | WeiStack is not running | step 2 |
| `command not found: ws`, or `The term 'ws' is not recognized` | this is a new window | go to this folder, and do the last block of step 2 again |
| the page says that the code is not right | it is older than 10 minutes, was used, or WeiStack was started again | run `ws approvals enroll` again |
| `This is not the address of the approval page` | WeiStack was started again: the address is new, and what waited is gone | give the agent the task again. Its answer names the new page, and so does `ws approve` with the **new** ID |
| the page does not load at all | WeiStack is not running, or this browser does not find names that end in `.localhost` | step 2, or another browser |
| `no such approval` | the ID is an old one, or WeiStack was started again | give the agent the task again, and copy the new ID |
| no QR code, or the phone does not connect | Bluetooth is off on one of the two | turn it on, and try again |
| `WeiStack.0903` | Ada's no holds for 10 minutes | wait, or go on with step 9 |
| lines with `501` and `Not Implemented` in the second window | Terraform asks for details of a database that WeiStack does not have, and goes on without them | nothing: this is normal |
| `address already in use`, or `Only one usage of each socket address` | another WeiStack runs on this computer | stop it. Or use other ports, as below |

**Other ports.** Add `-port 8790 -approvals-port 8792` to the start command.
In the first window, and in every new one, run `export WEISTACK_PORT=8790`
(Windows: `$env:WEISTACK_PORT = 8790`) and **then** the last block of step 2.
Add `-approvals-port 8792` to every `ws approvals enroll`.
