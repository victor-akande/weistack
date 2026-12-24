# Example: a production-style web app

This guide deploys a three-tier web application on WeiStack, from an empty
machine to a running stack, then operates it, breaks it, recovers it, tests
it in CI, and tears it down. It uses every way of reaching WeiStack:

| Tool | Who uses it | What for |
| --- | --- | --- |
| **Terraform** | the administrator; the deployer | IAM; the whole stack |
| **curl** with an IAM token | the operator | reading the stack after signing in with a password |
| **KooCLI** (`hcloud`) | the operator | day-to-day checks |
| **Python SDK** and **OBS SDK for Python** | the deployer | the release: reading the database's address, uploading the site |
| **AWS CLI** (S3-compatible) | the deployer | syncing backups to the bucket |
| **Go SDK** | the operator | a smoke check that fails when the stack is unhealthy |
| **GitHub Action** | CI | testing every change to the stack |
| **`weistack` itself** | the cloud's administrator | service, credentials, faults, backup and restore |

WeiStack emulates Huawei Cloud's APIs: every resource below is created,
tracked and reported as Huawei Cloud would, with permissions checked on
every request. No virtual machine boots and no database serves queries,
so this is the stack's control plane, the part Terraform, SDKs and CI
talk to.

You do not need to know WeiStack or Huawei Cloud. Do the steps in order,
paste each block as it is, and compare what you see with what the guide
shows. IDs, dates and some addresses will differ on your machine. The
whole guide takes about 45 minutes the first time, most of it installing
tools. It costs nothing and needs no cloud account.

## Words used here

| Word | What it means |
| --- | --- |
| Region, zone | a region is a place where the cloud has data centres; a zone is one part of it |
| Project | the part of an account, in one region, that holds its resources |
| VPC, subnet | a VPC is a private network in the cloud; a subnet is a range of addresses inside it |
| ECS server | a virtual machine in the cloud |
| EIP | a public internet address you can attach to something |
| ELB | the load balancer: it shares visitors between the servers that pass its health check |
| NAT gateway | lets servers without a public address reach the internet; its SNAT rules say which subnets may |
| RDS | a database the cloud runs for you |
| OBS bucket | a named place to store files, called objects |
| KMS key | a key the cloud keeps and uses to encrypt your data |
| IAM | decides who may do what: users belong to groups, and groups hold permissions |
| Access key | a public ID and a secret; programs sign their requests with it |
| Token | proof that you signed in with a password; sent with each request |
| Terraform | reads files that describe a stack (`.tf`), and creates, changes or destroys it to match |
| CA | a certificate authority: a computer trusts HTTPS certificates signed by the CAs it knows |
| Proxy | a server that receives requests meant for others; here, WeiStack answers those meant for Huawei Cloud |

## What you build

![Visitors reach the load balancer's public IP (EIP) from the internet. In Huawei Cloud, in the region ap-southeast-1, the VPC 10.0.0.0/16 has two subnets. The web subnet 10.0.1.0/24 has the load balancer (ELB, HTTP port 80, health check /healthz) in front of the servers web-1 in zone a and web-2 in zone b, each with an encrypted data disk. The db subnet 10.0.2.0/24 has an encrypted RDS MySQL 8.0 database whose port 3306 is open to the web tier only. A NAT gateway with its own EIP gives both subnets outbound access (SNAT). In the region but outside the VPC, a KMS key encrypts the disks, the database and the bucket. Outside the region, the global services: an encrypted OBS bucket for the site and backups, and IAM with the deployer and the operator.](../../docs/diagrams/web-app.svg)

Three people share the work, each with only the permissions they need:

- the **administrator** holds WeiStack's administrator keys and sets up IAM;
- the **deployer** (`web-app-deployer`, a key) builds and changes the
  stack, and can do nothing in IAM;
- the **operator** (`web-app-operator`, a password and a key) can look at
  everything and change nothing.

## Two machines

| Machine | Role |
| --- | --- |
| the **cloud machine** | runs WeiStack as a service, as a cloud region would be |
| the **workstation** | where people run Terraform, the CLIs and the scripts |

**One computer can play both roles**, and is the easiest way to start: use
one terminal as the cloud machine and a second as the workstation. The
guide is written for Ubuntu 24.04, where you can use `sudo`:

| You have | Use |
| --- | --- |
| Ubuntu 24.04, on a computer or a virtual machine | that machine |
| macOS | an Ubuntu virtual machine (below) |
| Windows | Ubuntu in WSL (below); in step 1, run WeiStack [in a terminal](#run-it-in-a-terminal-instead) |
| An Ubuntu container | the container; in step 1, run WeiStack [in a terminal](#run-it-in-a-terminal-instead) |

On macOS, with [Homebrew](https://brew.sh), in the Terminal app. Run the
last line again, in another window, for each further terminal:

```bash
brew install --cask multipass
multipass launch 24.04 --name weistack --cpus 2 --memory 4G --disk 20G
multipass shell weistack
```

On Windows, in PowerShell opened with "Run as administrator". Restart if
it asks to, then open **Ubuntu** from the Start menu for each terminal:

```powershell
wsl --install -d Ubuntu-24.04
```

With two machines, they reach each other over a private network. Either
way the workstation talks to WeiStack over HTTPS with
[`-lan`](../../docs/lan.md), with credentials checked on every request.

## 1. The cloud machine: WeiStack as a service

**On the cloud machine.** Download the release, check it, and install it:

```bash
sudo apt-get update && sudo apt-get install -y curl ca-certificates openssl
cd /tmp
VERSION=0.7.1
FILE="weistack_${VERSION}_linux_$(dpkg --print-architecture).tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$VERSION/$FILE"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$VERSION/checksums.txt"
sha256sum --check --ignore-missing checksums.txt
tar -xzf "$FILE" weistack
sudo install -m 0755 weistack /usr/local/bin/weistack
weistack version
```

The check must say `OK`, and the last line starts with the version:

```text
weistack_0.7.1_linux_amd64.tar.gz: OK
weistack v0.7.1 (commit ..., built ...)
```

Optional: with the [GitHub CLI](https://cli.github.com/), signed in, also
check that the archive was built by the project's release workflow:
`gh attestation verify "$FILE" --repo victor-akande/weistack`.

Install and start it as its own user, under systemd, which also starts it
again after a reboot. On WSL or in a container this step is refused: go to
[Run it in a terminal instead](#run-it-in-a-terminal-instead).

```bash
sudo /usr/local/bin/weistack service install -- -lan
systemctl status weistack --no-pager --lines=3
```

It lists the files it wrote, then:

```text
listening on 127.0.0.1:8780 and [::1]:8780
lan: port 8781
proxy CA SHA-256: ...
LAN CA SHA-256: ...
operator commands: ...
```

The status shows `Active: active (running)`. To see what `service install`
would do without doing it, add `-print` before the `--`
([Running as a service](../../docs/service.md)).

The service runs `weistack -persist -iam=enforce -lan`:

- `-persist` keeps everything in `/var/lib/weistack/data` across restarts;
- `-iam=enforce` checks every request's signature and permissions;
- `-lan` serves other machines over HTTPS on port 8781, and keeps the
  plain-HTTP port 8780 on loopback.

The unit is hardened and socket-activated: WeiStack can write only its state
directory, and `service install` prints the SHA-256 fingerprints of both CAs.

WeiStack generated its administrator keys and certificate authorities on
first start. Print the keys; the administrator needs them in step 3. Keep
them private:

```bash
sudo /usr/local/bin/weistack credentials -service
```

```text
export HUAWEICLOUD_SDK_AK=... HUAWEICLOUD_SDK_SK=...
export HW_ACCESS_KEY=... HW_SECRET_KEY=...
```

Print the fingerprints of its two CAs, to check the copies the
workstation downloads (the LAN CA signs the `-lan` port's own certificate,
and the proxy CA the Huawei Cloud names WeiStack answers):

```bash
sudo /usr/local/bin/weistack ca -lan -service | openssl x509 -noout -fingerprint -sha256
sudo /usr/local/bin/weistack ca -service | openssl x509 -noout -fingerprint -sha256
```

```text
sha256 Fingerprint=94:EA:26:01:...
sha256 Fingerprint=5B:0C:7D:F2:...
```

With two machines, note the cloud machine's address, which `hostname -I`
prints first. If a firewall runs there, open port 8781 to the workstation's
network only, for example
`sudo ufw allow from 192.168.1.0/24 to any port 8781 proto tcp`.

Go on to [step 2](#2-the-workstation-tools-and-trust).

### Run it in a terminal instead

Only for WSL or a container, or if you do not want a service. Start
WeiStack with the same settings and leave this terminal open; it prints
its log here:

```bash
mkdir -p ~/weistack-cloud
weistack -persist -iam=enforce -lan -data-dir ~/weistack-cloud/data -tls-dir ~/weistack-cloud/tls
```

It is ready when it prints `WeiStack v0.7.1 is ready`. In a second
terminal on the same machine, print the administrator's keys and the two
fingerprints:

```bash
weistack credentials -tls-dir ~/weistack-cloud/tls
weistack ca -lan -tls-dir ~/weistack-cloud/tls | openssl x509 -noout -fingerprint -sha256
weistack ca -tls-dir ~/weistack-cloud/tls | openssl x509 -noout -fingerprint -sha256
```

Later steps have a block for this way of running it too.

## 2. The workstation: tools and trust

**On the workstation** (with one computer: a second terminal). First tell
the shell where the cloud machine is. With one computer, that is
`127.0.0.1`:

```bash
export CLOUD=127.0.0.1
```

With two machines, use the cloud machine's address, for example
`export CLOUD=192.168.1.20`.

### Trust WeiStack's CA

Download both CAs and compare their fingerprints with the ones the cloud
machine printed:

```bash
curl -fsSk -o ~/weistack-lan-ca.pem "https://$CLOUD:8781/_weistack/lan-ca"
curl -fsSk -o ~/weistack-ca.pem "https://$CLOUD:8781/_weistack/ca"
openssl x509 -noout -fingerprint -sha256 -in ~/weistack-lan-ca.pem
openssl x509 -noout -fingerprint -sha256 -in ~/weistack-ca.pem
```

If the two lines are the ones from step 1, trust them:

```bash
sudo cp ~/weistack-lan-ca.pem /usr/local/share/ca-certificates/weistack-lan.crt
sudo cp ~/weistack-ca.pem /usr/local/share/ca-certificates/weistack.crt
sudo update-ca-certificates
curl -fsS "https://$CLOUD:8781/_weistack/health"
```

```text
2 added, 0 removed; done.
{"status":"ok","version":"v0.7.1",...}
```

The last command verifies WeiStack's certificate with the system's CAs.
Each WeiStack CA can sign only the names WeiStack answers. The proxy CA
signs Huawei Cloud's domains and loopback, and the LAN CA the cloud
machine's own names and addresses. So trusting them does not let them
impersonate other sites or intranet services.

### Install the tools

This takes a few minutes. The Go lines replace any Go already in
`/usr/local/go`:

```bash
sudo apt-get update
sudo apt-get install -y curl jq unzip gnupg git python3-venv ca-certificates

# Terraform, from HashiCorp's repository
curl -fsSL https://apt.releases.hashicorp.com/gpg | sudo gpg --dearmor -o /usr/share/keyrings/hashicorp.gpg
echo "deb [signed-by=/usr/share/keyrings/hashicorp.gpg] https://apt.releases.hashicorp.com $(. /etc/os-release; echo "$VERSION_CODENAME") main" \
  | sudo tee /etc/apt/sources.list.d/hashicorp.list
sudo apt-get update && sudo apt-get install -y terraform

# Go, for the smoke check
curl -fsSL "https://go.dev/dl/$(curl -fsSL 'https://go.dev/VERSION?m=text' | head -1).linux-$(dpkg --print-architecture).tar.gz" -o /tmp/go.tgz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tgz
sudo ln -sf /usr/local/go/bin/go /usr/local/bin/go

# KooCLI, Huawei's installer; it leaves hcloud readable by root only
curl -fsSL -o /tmp/hcloud_install.sh https://ap-southeast-3-hwcloudcli.obs.ap-southeast-3.myhuaweicloud.com/cli/latest/hcloud_install.sh
sudo bash /tmp/hcloud_install.sh -y
sudo chmod 755 /usr/local/bin/hcloud
hcloud configure set --cli-agree-privacy-statement=true

terraform version && go version && hcloud version
```

The last line prints the three versions. `--cli-agree-privacy-statement`
accepts KooCLI's privacy statement, which it otherwise stops to ask about.

Get this example and its Python tools (the Python SDK, the OBS SDK and the
AWS CLI, pinned in [`requirements.txt`](requirements.txt)):

```bash
git clone https://github.com/victor-akande/weistack.git ~/weistack
cd ~/weistack/examples/web-app
python3 -m venv ~/weistack-venv
~/weistack-venv/bin/pip install -r requirements.txt
. ~/weistack-venv/bin/activate
```

The OBS SDK for Python cannot use an HTTPS proxy, so it calls OBS's own
name on the `-lan` port. Point that name at the cloud machine:

```bash
echo "$CLOUD obs.ap-southeast-1.myhuaweicloud.com" | sudo tee -a /etc/hosts
```

### How the tools reach WeiStack

[`use.sh`](use.sh) sets everything a tool needs to act as one of the roles:

```bash
export WEISTACK="https://$CLOUD:8781"
```

From step 4 on, `. ./use.sh deployer` or `. ./use.sh operator` switches
role. The dot at the start matters: it changes the shell you are in. The
script needs the keys step 3 creates, so do not run it yet. It sets:

- **Keys:** the role's, from `secrets/` (step 3), in the variables
  Terraform, the SDKs, KooCLI and the AWS CLI read.
- **Proxy:** `HTTPS_PROXY` is WeiStack's `-lan` port. The tools keep Huawei
  Cloud's real endpoints, `https://vpc.ap-southeast-1.myhuaweicloud.com`
  and so on, and WeiStack answers them. Nothing in Terraform or the scripts
  names WeiStack.
- **Exceptions:** over `-lan`, WeiStack answers only what it emulates.
  KooCLI's metadata downloads, and requests addressed to the cloud machine
  itself (the AWS CLI's), go direct (`NO_PROXY`).
- **Certificates:** Python and the AWS CLI are pointed at the system's CA
  bundle, which now holds WeiStack's CA.

Every command from here on runs on the workstation, in
`~/weistack/examples/web-app`, unless it says otherwise.

### If you close the workstation's terminal

What you built is kept, but the shell's settings are not. Open a new
terminal and run this, with your own address for `CLOUD`. Then switch to
the role the step uses:

```bash
export CLOUD=127.0.0.1
export WEISTACK="https://$CLOUD:8781"
cd ~/weistack/examples/web-app
. ~/weistack-venv/bin/activate
out() { terraform -chdir=infra output -raw "$1"; }
if [ -s secrets/db-password ]; then       # from step 4 on
  export TF_VAR_project_id="$(terraform -chdir=iam output -raw project_id)"
  export TF_VAR_db_password="$(cat secrets/db-password)"
  P="$TF_VAR_project_id"
  BUCKET="$(out bucket)"
fi
```

If you closed it after scaling out in step 9, also run
`export TF_VAR_web_servers=3`.

If WeiStack runs in a terminal and you closed that one, start it again
with the same command. On WSL, check that `/etc/hosts` still has the line
above: WSL can write that file again when it starts.

## 3. The administrator sets up IAM

The administrator uses WeiStack's administrator keys once, to create the
two groups and two users with [`iam/main.tf`](iam/main.tf).

### Load the administrator's keys

Run **one** of these:

- **One computer, WeiStack as a service:**

  ```bash
  eval "$(sudo /usr/local/bin/weistack credentials -service)"
  ```

- **One computer, WeiStack in a terminal:**

  ```bash
  eval "$(weistack credentials -tls-dir ~/weistack-cloud/tls)"
  ```

- **Two machines:** copy the line that starts with `export HW_ACCESS_KEY=`,
  printed in step 1, and paste it into the workstation's terminal.

### Create the groups and users

```bash
install -d -m 700 secrets
(umask 077; echo "Ops-1$(openssl rand -hex 8)" > secrets/operator-password)
HTTPS_PROXY= terraform -chdir=iam init
```

It ends with `Terraform has been successfully initialized!`. Then:

```bash
HTTPS_PROXY="$WEISTACK" TF_VAR_operator_password="$(cat secrets/operator-password)" terraform -chdir=iam apply
```

Terraform lists what it will create and asks
`Do you want to perform these actions?` Type `yes` and press Enter, here
and at every later `apply` and `destroy`. It ends with:

```text
Apply complete! Resources: 18 added, 0 changed, 0 destroyed.

Outputs:

project_id = "9443a13a0d309689b94834149fbfe6ef"
```

Forget the administrator's keys in this shell:

```bash
unset HW_ACCESS_KEY HW_SECRET_KEY HUAWEICLOUD_SDK_AK HUAWEICLOUD_SDK_SK
```

`terraform init` runs without the proxy: it downloads the provider from
the public registry. After `. ./use.sh`, `direct` does the same:
`direct terraform init`, `direct go build`.

What it creates:

| Group | Permissions | Scope |
| --- | --- | --- |
| `web-app-deployers` | `VPC FullAccess`, `ECS FullAccess`, `EVS FullAccess`, `IMS ReadOnlyAccess`, `ELB FullAccess`, `NAT FullAccess`, `RDS FullAccess`, `KMS Administrator` | the region's project |
| | `OBS Administrator` | the account (OBS is a global service) |
| `web-app-operators` | `Tenant Guest` (read-only, every service) | all projects |

The deployer's and the operator's access keys are saved to
`secrets/deployer.csv` and `secrets/operator.csv`, readable only by you.
`.gitignore` keeps `secrets/` and Terraform's state out of Git.

The administrator's keys are not used again until step 11. In a team, the
administrator runs this step from their own machine.

## 4. The deployer builds the stack

```bash
. ./use.sh deployer
(umask 077; echo "Db-1$(openssl rand -hex 8)" > secrets/db-password)
export TF_VAR_project_id="$(terraform -chdir=iam output -raw project_id)"
export TF_VAR_db_password="$(cat secrets/db-password)"

direct terraform -chdir=infra init
terraform -chdir=infra apply
```

`use.sh` answers `acting as web-app-deployer (...) through https://...`.
Type `yes` when Terraform asks.

[`infra/`](infra/) creates 28 resources in about a minute. Terraform waits
for each to become ready, as against Huawei Cloud: the servers `ACTIVE`,
the database `ACTIVE`, the volumes attached. It ends with:

```text
Apply complete! Resources: 28 added, 0 changed, 0 destroyed.
```

Then define two shortcuts for the rest of the guide, and look at the
result:

```bash
P="$TF_VAR_project_id"
out() { terraform -chdir=infra output -raw "$1"; }
terraform -chdir=infra output
terraform -chdir=infra plan -detailed-exitcode   # 0: no changes
```

The outputs list the bucket, the IDs and the servers' addresses. The plan
ends with `No changes. Your infrastructure matches the configuration.`:
everything WeiStack reports back
matches what was written.

The provider is given the project ID (`TF_VAR_project_id`). Without it,
it would look the project up through IAM, which the deployer may not do:
`IAM.0003 Policy doesn't allow iam:projects:list to be performed`, as
Huawei Cloud answers.

## 5. The operator looks around

### With curl and an IAM token

The operator signs in with a password, as a person at a terminal would,
and uses the token:

```bash
. ./use.sh operator
TOKEN=$(curl -sS -D - -o /dev/null https://iam.ap-southeast-1.myhuaweicloud.com/v3/auth/tokens \
  -H 'Content-Type: application/json' -d @- <<EOF | tr -d '\r' | sed -n 's/^[Xx]-[Ss]ubject-[Tt]oken: //p'
{"auth": {"identity": {"methods": ["password"], "password": {"user": {
  "name": "web-app-operator", "password": "$(cat secrets/operator-password)", "domain": {"name": "weistack"}}}},
  "scope": {"project": {"id": "$P"}}}}
EOF
)

curl -sS "https://elb.ap-southeast-1.myhuaweicloud.com/v3/$P/elb/pools/$(terraform -chdir=infra output -raw pool_id)/members" \
  -H "X-Auth-Token: $TOKEN" | jq -c '.members[] | {address, operating_status}'
```

```json
{"address":"10.0.1.4","operating_status":"ONLINE"}
{"address":"10.0.1.5","operating_status":"ONLINE"}
```

curl reads `https_proxy` too, so it uses the same endpoints as every other
tool. The operator may read, but not change:

```bash
curl -sS "https://vpc.ap-southeast-1.myhuaweicloud.com/v1/$P/vpcs" -H "X-Auth-Token: $TOKEN" \
  -H 'Content-Type: application/json' -d '{"vpc":{"name":"rogue","cidr":"172.16.0.0/16"}}' | jq .message
```

```json
"Policy doesn't allow vpc:vpcs:create to be performed."
```

### With KooCLI

```bash
hcloud configure set --cli-profile=web-app-operator --cli-mode=AKSK --cli-region=ap-southeast-1 \
  --cli-access-key="$HW_ACCESS_KEY" --cli-secret-key="$HW_SECRET_KEY" --cli-project-id="$P"

hcloud ECS ListServersDetails --cli-profile=web-app-operator \
  | jq -c '.servers[] | {name, status, zone: ."OS-EXT-AZ:availability_zone"}'
hcloud RDS ListInstances --cli-profile=web-app-operator | jq -c '.instances[] | {name, status, private_ips}'
hcloud VPC ShowQuota/v2 --cli-profile=web-app-operator --type=vpc | jq -c '.quotas.resources[]'
```

```text
Configuration successful.
{"name":"web-app-web-2","status":"ACTIVE","zone":"ap-southeast-1b"}
{"name":"web-app-web-1","status":"ACTIVE","zone":"ap-southeast-1a"}
{"name":"web-app-prod","status":"ACTIVE","private_ips":["10.0.2.2"]}
{"type":"vpc","used":1,"quota":150,"min":0}
```

The quota is Huawei Cloud's default for a new account; WeiStack enforces
it ([quotas](../../docs/quotas.md)).

## 6. The deployer releases the site

[`release.py`](release.py) is what a release job runs:

```bash
. ./use.sh deployer
python release.py v1
```

```text
database web-app-prod: ACTIVE at 10.0.2.2:3306
uploaded releases/v1/config.json (KMS-encrypted)
uploaded current/config.json (KMS-encrypted)
uploaded releases/v1/index.html (KMS-encrypted)
uploaded current/index.html (KMS-encrypted)
```

1. **Huawei's Python SDK** reads the database's address from RDS, through
   the proxy.
2. The site's configuration is rendered with it.
3. **The OBS SDK for Python** uploads the site, and checks that OBS
   encrypted every object with the stack's KMS key: the bucket encrypts
   by default (`sse_algorithm = "kms"` in [`infra/main.tf`](infra/main.tf)).

Uploading to an SSE-KMS bucket needs KMS permission as well as OBS's
(`kms:cmk:createDataKey`): the deployer's `KMS Administrator` in the
region's project gives it.

## 7. The deployer syncs backups with the AWS CLI

OBS is S3-compatible, so S3 tools work. The AWS CLI addresses WeiStack's
`/obs` endpoint directly:

```bash
mkdir -p backups && echo "-- web-app database dump" | gzip > "backups/db-$(date -u +%Y%m%d).sql.gz"
BUCKET="$(terraform -chdir=infra output -raw bucket)"
aws configure set default.s3.addressing_style path

aws --endpoint-url "$WEISTACK/obs" s3 sync backups/ "s3://$BUCKET/backups/" \
  --sse aws:kms --sse-kms-key-id "$(terraform -chdir=infra output -raw kms_key_id)"
aws --endpoint-url "$WEISTACK/obs" s3 ls "s3://$BUCKET/" --recursive
```

```text
2026-12-24 03:42:55         45 backups/db-20261224.sql.gz
2026-12-24 03:42:52         66 current/config.json
2026-12-24 03:42:52         57 current/index.html
2026-12-24 03:42:52         66 releases/v1/config.json
2026-12-24 03:42:52         57 releases/v1/index.html
```

## 8. The operator runs the smoke check

[`smoke/`](smoke/main.go) is a Go program, built on Huawei's Go SDK, that
checks the stack with read-only keys and exits non-zero when something is
wrong. The first line builds it. Run it after every change, or from
monitoring:

```bash
(cd smoke && direct go build -o ../bin/smoke .)
. ./use.sh operator
./bin/smoke -project "$P" -pool "$(out pool_id)" -nat "$(out nat_gateway_id)" -db "$(out db_id)" -servers "$(out web_server_count)"
```

```text
ok   web servers                  2 ACTIVE, want 2
ok   load balancer members        2 ONLINE, want 2
ok   NAT gateway                  ACTIVE
ok   database                     ACTIVE
the stack is healthy
```

The Go SDK does not read `HTTPS_PROXY`: the program sets the proxy from
`WEISTACK`, and verifies WeiStack's certificate with the system's CAs.

## 9. Day 2: scale out, with a failure

Traffic grows and the deployer adds a third web server. To rehearse what
happens when the cloud fails, the cloud's administrator first makes the
next server build fail. **On the cloud machine:**

```bash
sudo /usr/local/bin/weistack admin POST faults \
  '{"type": "lifecycle", "transition": "ecs.server.build", "times": 1}' -service
```

Or, if WeiStack runs in a terminal, from a second terminal:

```bash
weistack admin POST faults '{"type": "lifecycle", "transition": "ecs.server.build", "times": 1}' \
  -tls-dir ~/weistack-cloud/tls
```

It answers with the fault, `"remaining":1`.

**On the workstation**, scale to three. This apply is meant to fail:

```bash
. ./use.sh deployer
export TF_VAR_web_servers=3
terraform -chdir=infra apply
```

```text
Error: Job failed with code Ecs.0000: one or more sub-jobs failed
```

The smoke check sees it:

```bash
. ./use.sh operator
./bin/smoke -project "$P" -pool "$(out pool_id)" -nat "$(out nat_gateway_id)" -db "$(out db_id)" -servers 3
```

```text
FAIL web servers                  2 ACTIVE, want 3
FAIL load balancer members        2 ONLINE, want 3
ok   NAT gateway                  ACTIVE
ok   database                     ACTIVE
2 check(s) failed
```

Terraform marked the failed server tainted. Apply again, and it is
replaced:

```bash
. ./use.sh deployer
terraform -chdir=infra apply      # huaweicloud_compute_instance.web[2] is tainted, so must be replaced
```

When it says `Apply complete!`, check again:

```bash
. ./use.sh operator
./bin/smoke -project "$P" -pool "$(out pool_id)" -nat "$(out nat_gateway_id)" -db "$(out db_id)" -servers "$(out web_server_count)"
```

```text
ok   web servers                  3 ACTIVE, want 3
ok   load balancer members        3 ONLINE, want 3
...
the stack is healthy
```

[Faults](../../docs/faults.md) can also throttle a service, delay
requests, or leave a database or NAT gateway failed.

### Back up and restore the cloud itself

The cloud machine's data is WeiStack's: a backup holds every account,
resource, key and object (including the vault key, so `-out` creates it with
mode `0600`). **On the cloud machine**, back it up while it runs, then
rehearse restoring from it:

```bash
backup="weistack-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
sudo /usr/local/bin/weistack backup -service -out "$backup"
sudo sh -c '/usr/local/bin/weistack restore - -service < "$1"' _ "$backup"
```

`restore - -service` unpacks while WeiStack runs, stops the service only for
the swap, verifies the restart, and prints a review of restored principals
(see [Running as a service](../../docs/service.md#8-restore-journal-and-rollback)).

If WeiStack runs in a terminal, back it up from a second terminal:

```bash
weistack backup -out ~/weistack-cloud/backup.tar.gz -data-dir ~/weistack-cloud/data -tls-dir ~/weistack-cloud/tls
```

Then stop WeiStack with **Ctrl+C** in its own terminal, and start it from
the restored copy there:

```bash
weistack restore ~/weistack-cloud/backup.tar.gz -data-dir ~/weistack-cloud/data-restored
weistack -persist -iam=enforce -lan -data-dir ~/weistack-cloud/data-restored -tls-dir ~/weistack-cloud/tls
```

The smoke check on the workstation passes again. The service keeps the data
from before the restore in `/var/lib/weistack/data.before-restore-*`; remove
it once satisfied. Copy the backups off the machine as you would any other.

## 10. Test every change in CI

[`ci/web-app.yml`](ci/web-app.yml) is a GitHub Actions workflow for the
repository that holds these files. On each pull request it starts
WeiStack inside the job with the [GitHub Action](../../docs/github-action.md):

```yaml
- uses: victor-akande/weistack@v0.7.1
  id: weistack
  with:
    iam: enforce
    args: -lan
    proxy: false
```

It then trusts the action's CA, installs the tools, and runs
[`test.sh`](test.sh), which does steps 3 to 9 and 11 as written here: the
administrator's IAM, the deployer's stack and a second plan, the
operator's token and denial, the release, the backup sync, the smoke
check, scaling out, and the teardown. A typo, a missing permission or a
resource that never becomes healthy fails the pull request, not
production. No cloud account, secret or bill is involved.

`test.sh` runs against your own WeiStack as well. It uses the same names
and destroys everything at the end, so run it only after step 11's
`destroy` commands, before you remove WeiStack. Load the administrator's
keys as in [step 3](#load-the-administrators-keys), then:

```bash
ADMIN_AK="$HW_ACCESS_KEY" ADMIN_SK="$HW_SECRET_KEY" ./test.sh
```

It takes about four minutes and ends with `PASS`.

## 11. Tear down

The deployer empties the bucket and destroys the stack. Type `yes` when
Terraform asks:

```bash
. ./use.sh deployer
aws --endpoint-url "$WEISTACK/obs" s3 rm "s3://$BUCKET/" --recursive
terraform -chdir=infra destroy
```

It ends with `Destroy complete! Resources: 32 destroyed.` The KMS key is
scheduled for deletion in 7 days, as on Huawei Cloud.

Then the administrator removes the users and groups. Load the
administrator's keys as in [step 3](#load-the-administrators-keys), and:

```bash
HTTPS_PROXY="$WEISTACK" TF_VAR_operator_password="$(cat secrets/operator-password)" terraform -chdir=iam destroy
```

Only when it says `Destroy complete! Resources: 18 destroyed.`, remove the
saved keys and files, and Terraform's state, which holds the passwords:

```bash
rm -rf secrets site backups iam/terraform.tfstate* infra/terraform.tfstate*
unset HW_ACCESS_KEY HW_SECRET_KEY HUAWEICLOUD_SDK_AK HUAWEICLOUD_SDK_SK
```

Going on to another example? Stop here: it can use the same WeiStack and
workstation. Otherwise, make the workstation forget WeiStack:

```bash
sudo rm /usr/local/share/ca-certificates/weistack-lan.crt /usr/local/share/ca-certificates/weistack.crt
sudo update-ca-certificates --fresh
sudo sed -i '/ obs\.ap-southeast-1\.myhuaweicloud\.com$/d' /etc/hosts
hcloud configure delete --cli-profile=web-app-operator
rm -rf ~/weistack ~/weistack-venv ~/weistack-lan-ca.pem ~/weistack-ca.pem
```

To remove WeiStack, and all its data, from the cloud machine:

```bash
sudo /usr/local/bin/weistack service uninstall -purge -yes
sudo rm /usr/local/bin/weistack
```

If it runs in a terminal, stop it with **Ctrl+C**, then:

```bash
rm -rf ~/weistack-cloud
sudo rm /usr/local/bin/weistack
```

A Multipass machine goes away with `multipass delete --purge weistack`, on
the Mac.

## When something goes wrong

| What you see | Why | Fix |
| --- | --- | --- |
| `weistack service cannot be installed inside a container` | WSL and containers cannot run the service | [run it in a terminal](#run-it-in-a-terminal-instead) |
| `Failed to connect to ... port 8781` | WeiStack is not running, or `CLOUD` is wrong | `systemctl status weistack` on the cloud machine; `echo $CLOUD` |
| `use.sh: no secrets/deployer.csv` | step 3 did not finish, or you are in another folder | `cd ~/weistack/examples/web-app`; run step 3 |
| `Error fetching Auth credentials from ECS Metadata API` from Terraform | this shell has no keys | step 3: load the administrator's keys; later steps: `. ./use.sh deployer` |
| `direct: command not found`, `out: command not found`, or Terraform asks for `var.project_id` | a new terminal | [run its settings again](#if-you-close-the-workstations-terminal) |
| `Apply cancelled.` | Terraform got something other than `yes` | run the same command again, and type `yes` |
| `IAM.0003 Policy doesn't allow iam:projects:list` from the provider | the deployer may not read IAM | pass the project ID (`TF_VAR_project_id`), as step 4 does |
| `AccessDenied` from OBS on an upload | SSE-KMS needs KMS permission too | grant `KMS Administrator` in the region's project |
| `[APIE_ERROR]Failed to obtain service list` from KooCLI | over `-lan` WeiStack does not pass KooCLI's metadata downloads through | `. ./use.sh`, which sends them direct |
| `/usr/local/bin/hcloud: Permission denied` | Huawei's installer made it readable by root only | `sudo chmod 755 /usr/local/bin/hcloud` |
| `RemoteDisconnected` from the OBS SDK for Python | it cannot use an HTTPS proxy | the `/etc/hosts` entry of step 2 |
| `SSL certificate problem` | the CA is not in the system's store, or a WeiStack older than v0.3.0 | step 2; the cloud machine's log names refused clients |
| `proxy refused a request` in the cloud machine's log | over `-lan`, WeiStack answers only what it emulates | send that host direct (`NO_PROXY`) |

The cloud machine's log is `sudo journalctl -u weistack`, or the terminal
WeiStack runs in. Every request is
there, and every denial with the action and the reason.

## Not in this stack yet

These are common in production, but WeiStack does not emulate them yet, so
the stack leaves them out:

- tags on the VPC, the subnets, the RDS instance and the bucket;
- an RDS automated-backup policy (`backup_strategy`);
- versioning on the bucket.

Applying them fails with `WeiStack.0501` (or OBS's `NotImplemented`).
