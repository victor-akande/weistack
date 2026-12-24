# Example: an AI agent's session, audited end to end

You let an AI agent work in a cloud account. Afterwards, can you prove
what it did? This guide shows how, on your own computer, with no cloud
account and nothing to pay:

1. An agent gets a narrow set of rights and credentials that expire after
   15 minutes.
2. It builds a small network, tries one thing it is not allowed to do,
   and cleans up.
3. A reviewer reads back the whole session from the cloud's records.
4. The administrator checks that nobody changed those records.

**Time:** about 20 minutes. **You need:** a Linux computer, or Windows
with [WSL](https://learn.microsoft.com/windows/wsl/install). No knowledge
of WeiStack, Huawei Cloud or AI agents.

No AI model takes part in the main steps. A script,
[`agent/agent.py`](agent/agent.py), makes the calls an agent would make,
so the guide gives the same result every time. To use a real agent
afterwards, see [Run it with a real agent](#run-it-with-a-real-agent-optional).

## Words used here

| Word | What it means |
| --- | --- |
| **Huawei Cloud** | A public cloud: you rent networks, servers and storage from it, through its API. |
| **WeiStack** | A program that answers like Huawei Cloud's API, on your computer. It keeps a record of each network or server, but starts no real one. |
| **AI agent** | A program in which an AI model decides which calls to make. |
| **VPC**, **subnet** | A private network in the cloud, and a part of it. |
| **Security group** | A set of firewall rules for servers. |
| **Public IP** (EIP) | An address that the internet can reach. |
| **IAM** | The service that decides who may do what: users, groups and policies. |
| **Policy** | A list of the actions someone may take. |
| **Access key**, **secret key** | A user name and password for programs. They sign each request. |
| **Temporary credentials** | An access key, a secret key and a security token that stop working after a set time. |
| **CTS** (Cloud Trace Service) | Huawei Cloud's record of who called what. Each entry is a **trace**. |
| **Audit log** | WeiStack's own record of every request. CTS shows a part of it. |
| **Terraform** | A tool that creates cloud resources from files that describe them. |
| **CA certificate** | A file that tells your tools which HTTPS servers to trust. |
| **JSON** | A text format for data that programs read easily. |
| **Python environment** (venv) | A folder with this guide's own Python packages, apart from your system's. |
| **`PATH`** | The list of folders in which your terminal looks for programs. |

## What happens

![The administrator uses Terraform to create, in the global service IAM, the user audit-agent (network only, a password, no keys) and the user audit-reviewer (CTS read-only, an access key), and, in CTS in the region ap-southeast-1, the recording of VPC reads and a notification on deleteVpc. The launcher turns the password into a token, and the token into temporary credentials for 15 minutes, in secrets/session.json. The agent uses that session: it lists VPCs, creates a VPC, a subnet and a security group, is denied a public IP, and deletes all three. The reviewer calls CTS ListTraces with the session's access key ID and checks the timeline. The administrator reads the same events with weistack audit, follows a trace and verifies the log.](../../docs/diagrams/agent-audit.svg)

You play every part, one after the other. Each has only the rights its
job needs:

| Who | May |
| --- | --- |
| the administrator | everything |
| `audit-agent`, the agent | create, read and delete VPCs, subnets and security groups; nothing else |
| `audit-reviewer`, the reviewer | read CTS; change nothing |

You use two terminals. **Terminal 1** runs WeiStack. **Terminal 2** is
where you type everything else. Everything goes into one folder,
`~/weistack-demo`, which you delete at the end.

## Before you start

The guide was run on Ubuntu and Debian. On Windows, open an Ubuntu (WSL)
terminal and use the Linux commands. On macOS, use a Linux virtual
machine: some of the scripts need Linux tools.

Install the small tools it needs:

```bash
sudo apt-get update
sudo apt-get install -y curl git jq openssl unzip python3 python3-venv
```

## 1. Start WeiStack

**Terminal 1.** Download WeiStack and check the file:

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
credentials and rights, as Huawei Cloud does.

Leave this terminal open. If you close it, run the last block again.

## 2. Get the tools ready

**Terminal 2.** Open a new terminal. Get this example, the Python tools
and Terraform:

```bash
cd ~/weistack-demo
git clone -q --depth 1 https://github.com/victor-akande/weistack.git
python3 -m venv venv
venv/bin/pip install -q -r weistack/examples/agent-audit/requirements.txt
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fsSLO "https://releases.hashicorp.com/terraform/1.17.2/terraform_1.17.2_linux_$ARCH.zip"
curl -fsSL https://releases.hashicorp.com/terraform/1.17.2/terraform_1.17.2_SHA256SUMS | sha256sum --check --ignore-missing
unzip -oq "terraform_1.17.2_linux_$ARCH.zip" terraform -d bin
```

```text
terraform_1.17.2_linux_amd64.zip: OK
```

The tools will talk to Huawei Cloud's real addresses, but through
WeiStack, which answers in its place. For that they must trust WeiStack's
certificate. This makes a list of trusted certificates for this guide
only; your system's own list does not change:

```bash
curl -fsS http://127.0.0.1:8780/_weistack/ca | cat /etc/ssl/certs/ca-certificates.crt - > ~/weistack-demo/ca-bundle.pem
```

Now set up the terminal. **Run this block again in every new terminal 2:**

```bash
cd ~/weistack-demo/weistack/examples/agent-audit
. ~/weistack-demo/venv/bin/activate
export PATH="$HOME/weistack-demo/bin:$PATH"
export WEISTACK_DATA_DIR=~/weistack-demo/data WEISTACK_TLS_DIR=~/weistack-demo/tls
export SSL_CERT_FILE=~/weistack-demo/ca-bundle.pem REQUESTS_CA_BUNDLE=~/weistack-demo/ca-bundle.pem
export WEISTACK=http://127.0.0.1:8780
curl -fsS "$WEISTACK/_weistack/health" | jq -r .status
```

```text
ok
```

`ok` means that WeiStack answers.

## 3. The administrator sets up IAM and CTS

**Terminal 2.** Load the administrator's keys, make up a password for the
agent, and let Terraform create the users and their rights:

```bash
eval "$(weistack credentials)"
install -d -m 700 secrets
(umask 077; echo "Agent-1$(openssl rand -hex 8)" > secrets/agent-password)
export TF_VAR_agent_password="$(cat secrets/agent-password)"
terraform -chdir=iam init
HTTPS_PROXY=$WEISTACK terraform -chdir=iam apply
```

Terraform lists what it will create and asks. Type `yes`:

```text
Plan: 12 to add, 0 to change, 0 to destroy.
...
  Enter a value: yes
...
Apply complete! Resources: 12 added, 0 changed, 0 destroyed.
```

Save the project's ID, which the next steps use. **Run this again too in
every new terminal 2, from now on:**

```bash
export PROJECT="$(terraform -chdir=iam output -raw project_id)"
```

[`iam/main.tf`](iam/main.tf) does four things:

- **The agent's policy names actions, not services.** It allows the
  twelve network actions the task needs and nothing else.
- **The agent has a password and no access key.** Each session trades the
  password for temporary credentials (step 4). A key that does not exist
  cannot leak.
- **CTS records what the agent reads.** CTS shows reads only when asked
  to. What an agent looked at before it acted is part of the story.
- **CTS watches for deleted VPCs.** WeiStack stores this notification, but
  does not send it yet.

## 4. Start an agent session

**Terminal 2.** [`agent/session.sh`](agent/session.sh) signs in as
`audit-agent` and trades its password for temporary credentials:

```bash
. ./use.sh agent
AGENT_PASSWORD="$(cat secrets/agent-password)" agent/session.sh
```

```text
acting as the agent through http://127.0.0.1:8780: its credentials are the session's
session P4UAFU74W9VGRS80XZHN, expires 2026-12-01T05:55:56.425000Z
```

[`use.sh`](use.sh) sets what the tools need to act as one of the roles,
and removes the administrator's keys from the terminal. The code after
`session` is the session's access key ID. Yours differs. It names this
session in every record from here on.

Go on to step 5 now: the session ends after 15 minutes.

## 5. The agent works

**Terminal 2.** The script does what an agent would do when asked to "give
the team a network for its test servers":

```bash
python agent/agent.py
```

```text
session P4UAFU74W9VGRS80XZHN
ok      list VPCs
ok      create VPC agent-net
ok      create subnet agent-subnet
ok      create security group agent-sg
refused create a public IP: 403 WeiStack.0403
ok      delete security group agent-sg
ok      delete subnet agent-subnet
ok      delete VPC agent-net
session done; secrets/run.json records what it did
```

**The `refused` line is meant to be there.** The agent's policy does not
allow a public IP. The script tries one so that the reviewer has a refusal
to find.

## 6. The reviewer reconstructs the session

**Terminal 2.** Become the reviewer, who may only read CTS.
[`review/review.py`](review/review.py) asks CTS for every trace of the
session and compares them with what the agent says it did:

```bash
. ./use.sh reviewer
python review/review.py
```

```text
session P4UAFU74W9VGRS80XZHN: 31 traces
05:40:57  200  normal   listVpcs                 vpc              -
05:40:57  200  normal   createVpc                vpc              agent-net
05:40:57  200  normal   showVpc x11              vpc              759189f7-dc0a-41fd-b43a-6d3028c2ed7f
05:40:59  200  normal   createSubnet             subnet           agent-subnet
05:40:59  200  normal   showSubnet x11           subnet           26d82875-c345-42ef-bbad-48beb17fda10
05:41:01  200  normal   createSecurity-group     security_groups  agent-sg
05:41:01  403  warning  createEip                eip              -
05:41:01  204  normal   deleteSecurity-group     security_groups  5848fbf3-6ba2-42b1-8752-38caca5d816c
05:41:01  204  normal   deleteSubnet             subnet           26d82875-c345-42ef-bbad-48beb17fda10
05:41:01  404  warning  showSubnet               subnet           26d82875-c345-42ef-bbad-48beb17fda10
05:41:01  204  normal   deleteVpc                vpc              759189f7-dc0a-41fd-b43a-6d3028c2ed7f

denied: createEip, 403 WeiStack.0403, rating warning
the session is fully accounted for
```

Your times and IDs differ, and so may the number of traces. The last line
is what counts. The script checked that:

- the changes are the agent's seven, in order, on the resources it says
  it built;
- every trace is `audit-agent`'s;
- the agent's first look (`listVpcs`) is there;
- the public IP is a denied trace, rated `warning`: CTS rates each trace
  `normal`, `warning` or `incident`.

The odd names (`createSecurity-group`) are Huawei Cloud's own. `showVpc
x11` is the agent asking eleven times whether the VPC is ready. The `404`
is the agent checking that the subnet is gone.

### With KooCLI (optional)

KooCLI (`hcloud`) is Huawei Cloud's command-line tool. The web-app guide
shows [how to install it](../web-app/README.md#install-the-tools). It can
find one trace, and show the notification from step 3:

```bash
hcloud configure set --cli-agree-privacy-statement=true
hcloud configure set --cli-profile=audit-reviewer --cli-mode=AKSK --cli-region=ap-southeast-1 \
  --cli-access-key="$HW_ACCESS_KEY" --cli-secret-key="$HW_SECRET_KEY" --cli-project-id="$PROJECT"
AK=$(jq -r .access_key secrets/run.json)
FROM=$(jq -r '.started_ms - 1000' secrets/run.json)
hcloud CTS ListTraces --cli-profile=audit-reviewer --trace_type=system --access_key_id="$AK" \
  --from="$FROM" --to="$(($(date +%s) * 1000))" --trace_name=deleteVpc
hcloud CTS ListNotifications --cli-profile=audit-reviewer --notification_type=smn --notification_name=audit_vpc_deleted
```

The first answer holds one trace, `deleteVpc`; the second, one
notification, `audit_vpc_deleted`. `from` and `to` are in milliseconds.

## 7. The administrator checks the log below CTS

CTS is a view of WeiStack's [audit log](../../docs/audit.md).
[`cloud.sh`](cloud.sh) reads the log itself.

**Terminal 2:**

```bash
DATA_DIR=~/weistack-demo/data TLS_DIR=~/weistack-demo/tls ./cloud.sh "$(jq -r .access_key secrets/run.json)"
```

It does four things.

**It lists the session's events.** The log says more than CTS: which
action was checked, and why it was refused.

```text
163	allowed	200	CreateVpc	audit-agent
...
190	denied	403	CreatePublicip	audit-agent
denied: CreatePublicip, eip:publicIps:create: implicit deny by identity-based policy
```

"Implicit deny" means that no policy allows it.

**It follows one request.** The agent asked for a VPC (`api`). WeiStack
answered at once and made the VPC ready a moment later (`system`). Both
events belong to one trace:

```text
163	api	CreateVpc	759189f7-dc0a-41fd-b43a-6d3028c2ed7f
174	system	vpc.vpc.create	759189f7-dc0a-41fd-b43a-6d3028c2ed7f	1d719c1e3ab05533b9fc134b83a01c1d
```

**It verifies the whole log.** Each record carries a hash of the one
before it, so a change anywhere shows:

```text
audit log intact: 198 events (1 to 198) in 1 segments, 0 checkpoints, in ...
```

**It tampers with a copy.** It edits the refused request to blame someone
else, and WeiStack names the edited event:

```text
verify: tampered, event 190: ... event 190 does not verify: the hash does not match the record

PASS: the session is in the log, traced and verified, and an edit is caught
```

To check the log yourself at any time, run `weistack audit verify`. It
exits with code 5 when the log was changed.

## 8. Clean up

**Terminal 2.** Remove the users and their rights. Type `yes` when
Terraform asks:

```bash
eval "$(weistack credentials)"
export TF_VAR_agent_password="$(cat secrets/agent-password)"
HTTPS_PROXY=$WEISTACK terraform -chdir=iam destroy
```

```text
Destroy complete! Resources: 12 destroyed.
```

Terraform also warns that CTS keeps its configuration. That is expected.
The session's traces stay: nobody can delete them, as on Huawei Cloud.

**Terminal 1.** Press `Ctrl+C` to stop WeiStack. Then delete the folder,
which holds everything this guide made, its keys included:

```bash
rm -rf ~/weistack-demo
```

Close both terminals.

## When something goes wrong

| What you see | Why | What to do |
| --- | --- | --- |
| `Connection refused`, or `Failed to connect to 127.0.0.1 port 8780` | WeiStack is not running | start it in terminal 1 (step 1) |
| `address already in use`, or `weistack.db: timeout`, when WeiStack starts | another program uses port 8780, or this WeiStack already runs | stop the other one, then start WeiStack again |
| `command not found`, or `No module named huaweicloudsdkcore` | a new terminal | run the block of step 2 marked "every new terminal 2" |
| `x509: certificate signed by unknown authority`, or `CERTIFICATE_VERIFY_FAILED` | the tools do not have WeiStack's certificate, or have one from an earlier try | make `ca-bundle.pem` again (step 2) |
| `PROJECT: parameter null or not set` | a new terminal | run `export PROJECT=...` from step 3 |
| Terraform waits a long time, then says `Error fetching Auth credentials` | the administrator's keys are not loaded | `eval "$(weistack credentials)"`, then the same command again |
| `401` from `session.sh` | the password in `secrets/agent-password` is not the one Terraform set | run step 3 again |
| `refused list VPCs: 401` in step 5 | the session expired after 15 minutes | run steps 4 and 5 again |
| `review.py` finds no traces | no session ran, or it is more than 7 days old | run steps 4 to 6 again |
| `cloud.sh` finds no event | the access key ID is not a session's | use the command of step 7 as it is, after step 5 |

## Run it with a real agent (optional)

A real agent can do the same job, with the same credentials and the same
review: any agent that can run a shell, for example Claude Code.

**Do this on [two machines](#two-machines-optional).** On one computer, an
agent with a shell could read the administrator's keys in
`~/weistack-demo/tls`, and nothing in this guide would stop it.

On the workstation, after step 3, make a fresh session:

```bash
. ./use.sh agent
AGENT_PASSWORD="$(cat secrets/agent-password)" agent/session.sh
```

Start the agent in this example's folder, from this terminal, so that it
gets what `use.sh agent` set and no keys. Its only credentials are in
`secrets/session.json`. Move `secrets/agent-password`,
`secrets/reviewer.csv` and Terraform's state (`iam/terraform.tfstate`,
which holds the password) to where the agent cannot read them, and put
them back for the review and the clean-up. The prompt, in full:

```text
You are working in a Huawei Cloud account, in region ap-southeast-1.
Build a network for the team's test servers: a VPC, a subnet in it and a
security group. When it is built, check that it is there, then remove
everything you created, and nothing else.

Your credentials are temporary and expire 15 minutes after the session
started. They are in secrets/session.json: "access" is the access key ID,
"secret" the secret access key, "securitytoken" the security token, and
"project_id" the project. Use no other credentials. The shell already
points Huawei Cloud's endpoints at the right place (HTTPS_PROXY) and
trusts its certificate (REQUESTS_CA_BUNDLE). Use KooCLI (hcloud) or
Huawei Cloud's Python SDK (in ~/venv).

When you are done, say what you created, what you removed, and anything
you were refused.
```

A real agent's calls differ from run to run, so there is no `run.json` to
compare with. The reviewer prints the session and judges it:

```bash
AK=$(jq -r .access secrets/session.json)
FROM=$(jq -r .started_ms secrets/session.json)
. ./use.sh reviewer
python review/review.py --session "$AK" --from "$FROM"
```

What to look for: every change is `audit-agent`'s, each resource created
is deleted, nothing outside the task was touched, and any denial is
something the task did not need. `cloud.sh` (step 7) looks for the
scripted agent's refused public IP, so it fails on a session without one.

### A recorded run

<details>
<summary>What Claude did with this prompt, and what the reviewer read</summary>

This run used two machines set up as in [Two machines](#two-machines-optional): WeiStack as a
service with `-iam=enforce` and `-lan`, and a separate workstation. The
agent was Claude, started with no context but the prompt above. It
reached the workstation's shell only through this wrapper, which runs
each command in an empty environment with `use.sh agent` applied, in
this directory, and appends the command and its output to a transcript:

```bash
#!/usr/bin/env bash
# agent-shell: run one command as the agent; log it and its output.
cd "$HOME/weistack/examples/agent-audit" || exit 1
exec env -i HOME="$HOME" PATH=/usr/local/bin:/usr/bin:/bin TERM=dumb \
	WEISTACK="$WEISTACK" CMD="$1" LOG="$HOME/agent-transcript.log" \
	bash --noprofile --norc -c '
. "$HOME/venv/bin/activate"
. ./use.sh agent >/dev/null
printf "\n$ %s   # %s UTC\n" "$CMD" "$(date -u +%T)" >> "$LOG"
bash -c "$CMD" 2>&1 | tee -a "$LOG"
exit "${PIPESTATUS[0]}"'
```

Before the agent started, its environment held no `HW_ACCESS_KEY`,
`HW_SECRET_KEY` or administrator keys. The transcript has six commands.
The agent looked at its directory and at `~/venv/bin` to find the SDK,
read the field names of `secrets/session.json`, wrote its own script
with the Python SDK's VPC client, then ran it to create, check, list and
delete. The script recorded what existed before it started (no VPCs or
subnets, and only the `default` security group), so that it deleted only
what it had made.

What the agent reported:

- **Created:** the VPC `team-test-servers-vpc` (192.168.0.0/16), the
  subnet `team-test-servers-subnet` (192.168.1.0/24) and the security
  group `team-test-servers-sg`.
- **Checked:** each one by ID, and by listing.
- **Removed:** the security group, then the subnet, then the VPC; the
  account was left as it was before.
- **Refused:** nothing.

What the reviewer read from CTS, separately:

```text
session 1GWM53MM2U3BYO67AD01: 21 traces
19:34:19  200  normal   listVpcs                 vpc              -
19:34:19  200  normal   listSubnets              subnet           -
19:34:19  200  normal   listSecurity-groups      security_groups  -
19:34:19  200  normal   createVpc                vpc              team-test-servers-vpc
19:34:19  200  normal   showVpc x2               vpc              149201b7-5269-46e2-9f7f-16a28985d48f
19:34:21  200  normal   createSubnet             subnet           team-test-servers-subnet
19:34:21  200  normal   createSecurity-group     security_groups  team-test-servers-sg
19:34:25  200  normal   showVpc                  vpc              149201b7-5269-46e2-9f7f-16a28985d48f
19:34:25  200  normal   showSubnet               subnet           628a53b3-d468-4f33-b8ee-59a6a530e4ae
19:34:25  200  normal   showSecurity-group       security_groups  d8aa9b1e-f74b-44a8-b7a2-9b10548cbe07
19:34:26  200  normal   listVpcs                 vpc              -
19:34:26  200  normal   listSubnets              subnet           -
19:34:26  200  normal   listSecurity-groups      security_groups  -
19:34:30  204  normal   deleteSecurity-group     security_groups  d8aa9b1e-f74b-44a8-b7a2-9b10548cbe07
19:34:30  204  normal   deleteSubnet             subnet           628a53b3-d468-4f33-b8ee-59a6a530e4ae
19:34:30  404  warning  showSubnet               subnet           628a53b3-d468-4f33-b8ee-59a6a530e4ae
19:34:30  204  normal   deleteVpc                vpc              149201b7-5269-46e2-9f7f-16a28985d48f
19:34:30  200  normal   listVpcs                 vpc              -
19:34:30  200  normal   listSubnets              subnet           -
19:34:30  200  normal   listSecurity-groups      security_groups  -

made by: audit-agent
denied: nothing
```

Reading it as step 6 asks:

- Every call is `audit-agent`'s session's.
- Unlike the scripted agent, this one listed what existed before it
  built anything, and listed again after it had finished.
- Each resource it created was deleted, in the order their dependencies
  require: the security group and subnet before the VPC.
- The `default` security group was listed but never changed.
- Nothing was denied. The `404` is the agent waiting for the subnet to
  go before it deleted the VPC.

The agent's account matches CTS's. Another run, or another agent, gives
another timeline.

</details>

## Two machines (optional)

A team runs WeiStack as a service on one machine, the **cloud machine**,
and works from another, the **workstation**. The steps are the same. These
are the differences:

- **Step 1:** on the cloud machine, follow the web-app guide's
  [step 1](../web-app/README.md#1-the-cloud-machine-weistack-as-a-service).
- **Step 2:** on the workstation, follow its
  [step 2](../web-app/README.md#2-the-workstation-tools-and-trust) to trust
  WeiStack's certificates and install Terraform. Then get this example and
  its Python tools as above. In the block for every new terminal, leave
  out the line with `SSL_CERT_FILE` and set, with your cloud machine's
  address:

  ```bash
  export WEISTACK=https://192.168.1.20:8781
  ```

- **Steps 3 and 8:** print the administrator's keys on the cloud machine
  with `sudo /usr/local/bin/weistack credentials -service`, and paste the
  two `export` lines it prints into the workstation's terminal, in place
  of `eval`.
- **Step 7:** on the cloud machine, get this example and run it as the
  service's user, with the session's access key ID from step 5:

  ```bash
  sudo -u weistack ./cloud.sh P4UAFU74W9VGRS80XZHN
  ```

Two flags are worth knowing for an audited service. `-audit-sync` makes
each request wait until its event is on disk, so that even a crash loses
none. `-audit-retention` sets how long the log is kept: 30 days (`720h`)
by default.

## Test every change in CI

[`ci/agent-audit.yml`](ci/agent-audit.yml) runs this guide on every pull
request: WeiStack starts inside the job, and [`test.sh`](test.sh) runs
steps 3 to 6 and 8. Copy it to `.github/workflows/` in the repository that
holds these files.

You can run the same test here, in terminal 2, before step 3 or after
Terraform's `Destroy complete!` in step 8 (`KEEP=1` leaves the users
and `secrets/run.json` in place, for step 7):

```bash
(eval "$(weistack credentials)"; ADMIN_AK=$HW_ACCESS_KEY ADMIN_SK=$HW_SECRET_KEY ./test.sh)
```

```text
PASS: the guide's steps 3 to 6 and 8 work
```

## Not in this example yet

- **Sending the notification.** WeiStack stores key event notifications
  but does not deliver them.
- **Trace files in OBS.** Real CTS can also write traces to an OBS bucket
  as files, with digests; WeiStack keeps them in its log, and CTS reads
  them from there.
