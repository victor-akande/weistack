# Example: SSH keys and secrets, operated and audited

This guide gives a small stack a key pair and a secret the way a team runs
them on Huawei Cloud. Key Pair Service (KPS) keeps the bastion's SSH key,
and Cloud Secret Management Service (CSMS) keeps the application's API
token. The app reads the token at start, the deployer rotates it, the
operator checks everything without being able to read it, and the
administrator audits the whole account from WeiStack's inventory.

It uses WeiStack v0.7.1, and every way of reaching it:

| Tool | Who uses it | What for |
| --- | --- | --- |
| **Terraform** | the administrator; the deployer | IAM; the stack, its key pair and its secret |
| **AWS CLI** (S3-compatible) | the deployer | uploading the app's configuration, encrypted |
| **Python SDK** (CSMS) | the app; the deployer | reading the token; rotating it |
| **Go SDK** | the operator; the administrator | checking the stack; reading the inventory |
| **KooCLI** (`hcloud`) | the operator; the deployer | listing key pairs and secrets; recovering a private key |
| **curl** with an IAM token | the operator | following one request through WeiStack's log |
| **GitHub Action** | CI | testing every change to the stack |
| **`weistack` itself** | the cloud's administrator | the inventory, as JSON, with exit codes a script can trust |

WeiStack emulates Huawei Cloud's APIs, so every resource below is created,
checked and reported as Huawei Cloud would, with permissions checked on
every request. No virtual machine boots, so this is the stack's control
plane, the part Terraform, SDKs and CI talk to.

You do not need to know WeiStack or Huawei Cloud. Do the steps in order,
paste each block as it is, and compare what you see with what the guide
shows. IDs, fingerprints and dates will differ on your machine. Steps 1
and 2 take about 30 minutes, most of it installing tools, unless you did
them for the web-app example. The rest takes about 20. It costs nothing
and needs no cloud account.

## Words used here

| Word | What it means |
| --- | --- |
| Region, project | a region is a place where the cloud has data centres; a project is the part of an account, in one region, that holds its resources |
| VPC, subnet | a VPC is a private network in the cloud; a subnet is a range of addresses inside it |
| Bastion | the one server people log in to, to reach the others |
| ECS, EVS | ECS makes virtual machines; EVS makes their disks |
| EIP | a public internet address you can attach to something |
| Security group | a firewall: the list of who may connect to a server, and on which port |
| Key pair | two matching keys for SSH: the server gets the public one, and you log in with the private one |
| Fingerprint | a short code that identifies a key without showing it |
| KPS | keeps key pairs |
| CSMS secret | a password or token the cloud stores encrypted, in numbered versions |
| KMS key | a key the cloud keeps and uses to encrypt your data |
| OBS bucket | a named place to store files, called objects |
| IAM, policy | IAM decides who may do what: users belong to groups, and policies say what a group may do |
| Access key, token | a program signs requests with an access key; a person signs in with a password and gets a token |
| Terraform | reads files that describe a stack (`.tf`), and creates, changes or destroys it to match |
| Inventory | WeiStack's list of every resource in the account |
| CA, CA bundle | a certificate authority (CA) signs the certificates that HTTPS servers show; a CA bundle is a file with the authorities your tools trust |
| KooCLI | Huawei Cloud's command-line tool; its command is `hcloud` |
| AWS CLI | Amazon's command-line tool; it works with OBS too, which understands the same storage protocol (S3) |
| SDK | a library for calling the cloud from a program |
| JSON | a text format for data that programs read easily |
| DEW | the Huawei Cloud service family that KMS, KPS and CSMS belong to |
| Trace ID | a number that marks one request, so that you can find it again in a log |

## What you build

![In Huawei Cloud, in the region ap-southeast-1, the VPC 10.20.0.0/16 has the subnet 10.20.1.0/24 with a bastion server (ECS) and its encrypted system disk (EVS). A security group lets SSH reach the bastion from 10.0.0.0/8 only. In the region but outside the VPC: the bastion's public IP (EIP); its key pair, keys-bastion (KPS); the CSMS secret keys-api-token, the app's API token, in versions; and a KMS key, which encrypts the disk, the key pair's private key, the secret and the bucket. Outside the region, the global services: an OBS bucket with the app's configuration, which names the secret, and IAM with the deployer, the operator and the app.](../../docs/diagrams/keys-and-secrets.svg)

Three IAM users, each allowed only what its job needs:

| User | Group | May |
| --- | --- | --- |
| `keys-deployer` | `keys-deployers` | build and change the stack, the key pair and the secret; nothing in IAM |
| `keys-operator` | `keys-operators` | see everything, change nothing, and not read secret values |
| `keys-app` | `keys-apps` | read secret values, and nothing else |

## Two machines

This guide uses the same two machines as the
[web-app example](../web-app/README.md#two-machines): a **cloud machine**
that runs WeiStack as a service, and a **workstation** where people run
the tools. One computer can play both roles, with a terminal for each: that
section says how, on Linux, macOS and Windows.

Steps 1 and 2 install WeiStack and the tools, and take the longest. They
are the web-app guide's own first two steps, so you do them only once. You
need the right to use `sudo` on both machines.

## 1. The cloud machine: WeiStack as a service

Is WeiStack v0.7.1 still running from the web-app example? Go to
[step 2](#2-the-workstation-tools-and-trust). Otherwise do the web-app
guide's
[step 1](../web-app/README.md#1-the-cloud-machine-weistack-as-a-service),
all of it, then come back here. To check, on the cloud machine:

```bash
weistack version
curl -fsS http://127.0.0.1:8780/_weistack/health
```

```text
weistack v0.7.1 (commit ..., built ...)
{"status":"ok","version":"v0.7.1",...}
```

### Upgrade a service you already have

Skip this if you have just installed WeiStack. An upgrade keeps the
service's data, keys and CA. **On the cloud machine**, download and check
the new release:

```bash
cd /tmp
VERSION=0.7.1
FILE="weistack_${VERSION}_linux_$(dpkg --print-architecture).tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$VERSION/$FILE"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$VERSION/checksums.txt"
sha256sum --check --ignore-missing checksums.txt
```

When it says `OK`, back up, install the new binary, and run
`service install` again, which restarts the service:

```bash
tar -xzf "$FILE" weistack
sudo /usr/local/bin/weistack backup -service -out "before-v$VERSION.tar.gz"
sudo install -m 0755 weistack /usr/local/bin/weistack
sudo /usr/local/bin/weistack service install -- -lan
```

From v0.6, which has no `-service`, make the backup with this command in
place of the second line:

```bash
sudo -u weistack /usr/local/bin/weistack backup "/var/lib/weistack/before-v$VERSION.tar.gz" -data-dir /var/lib/weistack/data -tls-dir /var/lib/weistack/tls
```

A backup holds the key that protects stored secrets, so keep it private
(`-out` makes it readable by its owner only).

## 2. The workstation: tools and trust

**On the workstation.** Do the web-app guide's
[step 2](../web-app/README.md#2-the-workstation-tools-and-trust), all of
it, unless you have already done it for this WeiStack. It sets `CLOUD` and
`WEISTACK`, trusts WeiStack's CA, installs Terraform, Go and KooCLI, and
gets the examples into `~/weistack`.

In that same terminal, go to this example, install its Python tools, and
build the Go check used in steps 8 and 9:

```bash
cd ~/weistack/examples/keys-and-secrets
. ~/weistack-venv/bin/activate
pip install -r requirements.txt
(unset HTTPS_PROXY https_proxy; cd check && go build -o ../bin/check .)
echo "$WEISTACK"
```

The last line must print WeiStack's address, for example
`https://127.0.0.1:8781`. If it prints nothing, see
[If you close the workstation's terminal](#if-you-close-the-workstations-terminal).

[`use.sh`](use.sh) sets what a tool needs to act as one of the roles, as
in the web-app guide: the role's keys, the region, `HTTPS_PROXY` set to
WeiStack's `-lan` port (the tools keep Huawei Cloud's real endpoints), and
the system's CA bundle. From step 4 on, `. ./use.sh deployer`, `operator`
or `app` switches role. The dot at the start matters: it changes the shell
you are in.

Every command from here on runs on the workstation, in
`~/weistack/examples/keys-and-secrets`, unless it says otherwise.

### If you close the workstation's terminal

What you built is kept, but the shell's settings are not. Open a new
terminal and run this, with your own address for `CLOUD`. Then switch to
the role the step uses:

```bash
export CLOUD=127.0.0.1
export WEISTACK="https://$CLOUD:8781"
cd ~/weistack/examples/keys-and-secrets
. ~/weistack-venv/bin/activate
if [ -s secrets/deployer.csv ]; then      # from step 4 on
  export TF_VAR_project_id="$(terraform -chdir=iam output -raw project_id)"
fi
```

## 3. The administrator sets up IAM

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

- **Two machines:** run `sudo /usr/local/bin/weistack credentials -service`
  on the cloud machine, copy the line that starts with
  `export HW_ACCESS_KEY=`, and paste it into the workstation's terminal.

### Create the groups and users

```bash
install -d -m 700 secrets
(umask 077; echo "Ops-1$(openssl rand -hex 8)" > secrets/operator-password)
env -u HTTPS_PROXY -u https_proxy terraform -chdir=iam init
```

It ends with `Terraform has been successfully initialized!`. Then:

```bash
HTTPS_PROXY=$WEISTACK TF_VAR_operator_password="$(cat secrets/operator-password)" \
  terraform -chdir=iam apply
```

Terraform lists what it will create and asks
`Do you want to perform these actions?` Type `yes` and press Enter, here
and at every later `apply` and `destroy`. It ends with:

```text
Apply complete! Resources: 23 added, 0 changed, 0 destroyed.

Outputs:

project_id = "9443a13a0d309689b94834149fbfe6ef"
```

Forget the administrator's keys in this shell:

```bash
unset HW_ACCESS_KEY HW_SECRET_KEY HUAWEICLOUD_SDK_AK HUAWEICLOUD_SDK_SK
```

[`iam/main.tf`](iam/main.tf) grants each group Huawei Cloud's own system
policies. KPS and CSMS are part of DEW and have their own:
`DEW KeypairFullAccess` and `CSMS FullAccess` for the deployers, and
`Tenant Guest` for the operators.

The app gets a custom policy of three actions:

```json
{"Version": "1.1", "Statement": [{"Effect": "Allow",
  "Action": ["csms:secret:get", "csms:secretVersion:get", "kms:dek:decrypt"]}]}
```

Reading a secret's value takes two permissions: CSMS's, to read the
version, and KMS's, to decrypt the data key that encrypts it. Tenant Guest
has the first but not the second, so operators can see that the secret
exists, but not what it holds.

Each user's access key is written to `secrets/<role>.csv`.

## 4. The deployer builds the stack

```bash
. ./use.sh deployer
export TF_VAR_project_id="$(terraform -chdir=iam output -raw project_id)"
direct terraform -chdir=infra init   # "direct": without WeiStack, to download the provider
terraform -chdir=infra apply
```

`use.sh` answers `acting as keys-deployer (...) through https://...`. Type
`yes` when Terraform asks. After about 40 seconds:

```text
Apply complete! Resources: 13 added, 0 changed, 0 destroyed.
```

[`infra/main.tf`](infra/main.tf) creates the KMS key first, then:

- **The key pair**, `huaweicloud_kps_keypair` with `encryption_type =
  "kms"`. KPS generates it and keeps the private key, encrypted with the
  KMS key, so it can be recovered later (step 10). Terraform writes a copy
  to `secrets/bastion.pem`.
- **Its scope.** A key pair is its creator's by default, and no one else
  sees it, the operator included. The bastion's is the team's, so its
  scope is `account` (the API calls it `domain`).
- **The secret**, `huaweicloud_csms_secret`, from a random 40-character
  token, encrypted with the KMS key. The secret's own entry in Terraform's
  state holds only a hash, but `random_password`, which makes this first
  token, keeps it there in plain text. So treat the state files as
  secrets; step 12 deletes them. `ignore_changes = [secret_text]` leaves later
  versions to the rotation (step 7).
- **The bastion**, created with `key_pair`. WeiStack, like Huawei Cloud,
  refuses a server whose key pair does not exist (`Ecs.0314`).

Check that the saved key is the key pair's:

```bash
chmod 600 secrets/bastion.pem
ssh-keygen -l -E md5 -f secrets/bastion.pem
terraform -chdir=infra output -raw keypair_fingerprint; echo
```

The two fingerprints are the same:

```text
2048 MD5:b6:54:1a:57:ab:7c:d2:0b:ff:fe:f6:dd:d0:86:b4:58 no comment (RSA)
b6:54:1a:57:ab:7c:d2:0b:ff:fe:f6:dd:d0:86:b4:58
```

## 5. The deployer uploads the app's configuration

The configuration names the secret. It never holds the token:

```bash
jq -n --arg s "$(terraform -chdir=infra output -raw secret_name)" '{region: "ap-southeast-1", api_token_secret: $s}' > secrets/config.json
aws configure set default.s3.addressing_style path
aws --endpoint-url "$WEISTACK/obs" s3 cp secrets/config.json "s3://$(terraform -chdir=infra output -raw bucket)/config.json" \
  --sse aws:kms --sse-kms-key-id "$(terraform -chdir=infra output -raw kms_key_id)"
```

```text
upload: secrets/config.json to s3://keys-prod-config/config.json
```

## 6. The app reads its token

[`app/api_token.py`](app/api_token.py) is what an app does at start: it
reads the secret's current version with Huawei's Python SDK.

```bash
. ./use.sh app
python app/api_token.py read
```

```text
keys-api-token: version v1 (SYSCURRENT), token sha256 d818836391d7…
```

It prints a fingerprint of the token, never the token: an app should not
log its secrets either.

## 7. The deployer rotates the token

```bash
. ./use.sh deployer
python app/api_token.py rotate
. ./use.sh app
python app/api_token.py read
```

```text
keys-api-token: rotated v1 -> v2; SYSPREVIOUS is v1
keys-api-token: version v2 (SYSCURRENT), token sha256 683d7223af32…
```

A new version becomes `SYSCURRENT`. The one before stays readable as
`SYSPREVIOUS`, so instances that still hold it keep working until they
restart. Terraform still finds nothing to change (as the deployer,
`terraform -chdir=infra plan`).

## 8. The operator checks the stack

### With the Go SDK

[`check/`](check/main.go) uses Huawei's Go SDK with read-only credentials:

```bash
. ./use.sh operator
./bin/check -project "$TF_VAR_project_id" -server "$(terraform -chdir=infra output -raw server_id)" \
  -keypair keys-bastion -key-file secrets/bastion.pem -secret keys-api-token
```

```text
ok   bastion uses the key pair        key_name "keys-bastion"
ok   saved private key
ok   KPS fingerprint matches          fe:96:18:1a:08:15:f7:cd:e4:2f:6e:00:a3:fd:eb:c4
ok   KPS keeps the private key        is_key_protection true
ok   secret listed
ok   secret value refused             403 CSMS.0302
the stack is as expected
```

### With KooCLI

```bash
hcloud configure set --cli-agree-privacy-statement=true
hcloud configure set --cli-profile=keys-operator --cli-mode=AKSK --cli-region=ap-southeast-1 \
  --cli-access-key="$HW_ACCESS_KEY" --cli-secret-key="$HW_SECRET_KEY" --cli-project-id="$TF_VAR_project_id"
hcloud KPS ListKeypairs --cli-profile=keys-operator
hcloud CSMS ListSecrets --cli-profile=keys-operator
hcloud CSMS ShowSecretVersion --cli-profile=keys-operator --secret_name=keys-api-token --version_id=latest
```

The first two list `keys-bastion` and `keys-api-token` as JSON. The last
one is meant to fail, with `CSMS.0302` and an
`encoded_authorization_message`:

```text
  "error_code": "CSMS.0302",
  "error_msg": "The user role has no permission to access the interface.",
```

The `encoded_authorization_message` holds the details of the refusal, for
an administrator. KooCLI exits 0 even when the API returns
an error, so a script must read what it prints, as [`test.sh`](test.sh)
does.

### With curl, following one request

Sign in with the operator's password, then send a request with a W3C
`traceparent` header, as a traced client or an agent would. It carries a
trace ID that you choose, and WeiStack repeats that ID in the answer's
`traceresponse` header:

```bash
TOKEN=$(curl -sS -D - -o /dev/null https://iam.ap-southeast-1.myhuaweicloud.com/v3/auth/tokens \
  -H 'Content-Type: application/json' -d '{"auth": {"identity": {"methods": ["password"], "password": {"user": {
    "name": "keys-operator", "password": "'"$(cat secrets/operator-password)"'", "domain": {"name": "weistack"}}}},
    "scope": {"project": {"id": "'"$TF_VAR_project_id"'"}}}}' | tr -d '\r' | sed -n 's/^X-Subject-Token: //Ip')
trace=$(openssl rand -hex 16)
curl -sS -D - -o /dev/null "https://kms.ap-southeast-1.myhuaweicloud.com/v1/$TF_VAR_project_id/secrets" \
  -H "X-Auth-Token: $TOKEN" -H "traceparent: 00-$trace-$(openssl rand -hex 8)-01" | grep -i traceresponse
echo "$trace"
```

```text
Traceresponse: 00-87bc02fdad0e356f89035a148020db9d-e25ed120c584ede6-01
87bc02fdad0e356f89035a148020db9d
```

WeiStack joins the trace: `traceresponse` carries the same trace ID, and
step 11 finds the request in WeiStack's log by it.

A mistake gets a hint, in a header, so the body stays exactly Huawei
Cloud's:

```bash
curl -sS -D - -o /dev/null "https://kms.ap-southeast-1.myhuaweicloud.com/v1/$TF_VAR_project_id/secrets" \
  -H "X-Auth-Token: not-a-token" | grep -i x-weistack-hint
```

```text
X-Weistack-Hint: the X-Auth-Token is not one this WeiStack issued: get a token from POST /v3/auth/tokens
```

## 9. The administrator audits the account

[`GET /_weistack/inventory`](../../docs/inventory.md) lists every
resource in the account, with its tags and relationships, in the shapes
of Huawei Cloud's Config service. Under `-iam=enforce` only the
administrator may read it, signed like any API call. The Go check signs it
with the SDK's signer.

Load the administrator's keys as in
[step 3](#load-the-administrators-keys), then:

```bash
./bin/check -inventory \
  -server "$(terraform -chdir=infra output -raw server_id)" \
  -ids "vpc.vpcs=$(terraform -chdir=infra output -raw vpc_id),kps.keypairs=keys-bastion"
```

```text
ok   listed vpc.vpcs                  a7aab475-0e66-4128-bc09-c99371b09a46
ok   listed kps.keypairs              keys-bastion
ok   bastion isContainedIn vpc.vpcs   a7aab475-0e66-4128-bc09-c99371b09a46
     27 resources in the inventory
the stack is as expected
```

The number of resources can differ: keys waiting for deletion count too.
Step 10 starts by switching back to the deployer, which replaces the
administrator's keys in this shell.

[`test.sh`](test.sh) checks the bastion's four relationships, as Config
reports them: it `isContainedIn` the VPC, `isAttachedTo` its EIP and its
disk, and `isAssociatedWith` its security group.

## 10. The deployer recovers the private key

Lost `secrets/bastion.pem`? KPS kept it:

```bash
. ./use.sh deployer
hcloud configure set --cli-profile=keys-deployer --cli-mode=AKSK --cli-region=ap-southeast-1 \
  --cli-access-key="$HW_ACCESS_KEY" --cli-secret-key="$HW_SECRET_KEY" --cli-project-id="$TF_VAR_project_id"
(umask 077; hcloud KPS ExportPrivateKey --cli-profile=keys-deployer --keypair.name=keys-bastion \
  | jq -r .keypair.private_key > secrets/recovered.pem)
ssh-keygen -l -E md5 -f secrets/recovered.pem
```

The fingerprint is the one step 4 showed.

Exporting needs `kps:SSHKeyPair:exportPrivateKey`, which
`DEW KeypairReadOnlyAccess` does not grant, and KMS's permission to
decrypt.

## 11. On the cloud machine: the log and the inventory, as JSON

Find step 8's request by its trace ID, which step 8 printed last. With one
computer, use the workstation's terminal, which still has it in `$trace`.
With two machines, set it on the cloud machine first, as
`trace=87bc02fdad0e356f89035a148020db9d` with your own ID:

```bash
sudo journalctl -u weistack -o cat | grep "\"trace_id\":\"$trace\"" | jq -c '{method, host, path, status, operation}'
```

```json
{"method":"GET","host":"kms.ap-southeast-1.myhuaweicloud.com","path":"/v1/.../secrets","status":200,"operation":"ListSecrets"}
```

If WeiStack runs in a terminal, there is no journal, and its messages there
leave the trace ID out. Ask its audit log instead:

```bash
weistack admin GET "audit?trace_id=$trace" -tls-dir ~/weistack-cloud/tls -output json | jq -c '.events[] | {method: .op.method, path: .op.path, status: .result.status, operation: .op.operation}'
```

```json
{"method":"GET","path":"/v1/.../secrets","status":200,"operation":"ListSecrets"}
```

`weistack admin` signs calls to the admin API as the administrator, and
`-output json` makes its output and its failures machine-readable:

```bash
sudo /usr/local/bin/weistack admin GET 'inventory?type=kps.keypairs' -service -output json | jq '.resources[] | {name, created}'
sudo /usr/local/bin/weistack admin GET 'inventory?type=kps.nope' -service -output json; echo "exit $?"
```

Or, if WeiStack runs in a terminal:

```bash
weistack admin GET 'inventory?type=kps.keypairs' -tls-dir ~/weistack-cloud/tls -output json | jq '.resources[] | {name, created}'
weistack admin GET 'inventory?type=kps.nope' -tls-dir ~/weistack-cloud/tls -output json; echo "exit $?"
```

The second call asks for a type that does not exist, to show an error:

```text
{
  "name": "keys-bastion",
  "created": "2026-12-24T02:47:07Z"
}
{"error":{"kind":"api","exit_code":4,...,"hint":"give a type as provider.type, such as ecs.cloudservers; docs/inventory.md lists them"}}
exit 4
```

A script can tell failures apart by exit code: 2 a usage error, 3 WeiStack
unreachable, 4 the API refused, 5 a data or credentials problem.

## 12. Tear down

On the workstation. Type `yes` when Terraform asks:

```bash
. ./use.sh deployer
aws --endpoint-url "$WEISTACK/obs" s3 rm "s3://$(terraform -chdir=infra output -raw bucket)/" --recursive
terraform -chdir=infra destroy
```

It ends with `Destroy complete! Resources: 13 destroyed.` Load the
administrator's keys as in [step 3](#load-the-administrators-keys), and
remove the users:

```bash
HTTPS_PROXY=$WEISTACK TF_VAR_operator_password="$(cat secrets/operator-password)" \
  terraform -chdir=iam destroy
```

Only when it says `Destroy complete! Resources: 23 destroyed.`, remove the
saved keys, and Terraform's state files, which hold the operator's password
and the first token:

```bash
rm -rf secrets iam/terraform.tfstate* infra/terraform.tfstate*
unset HW_ACCESS_KEY HW_SECRET_KEY HUAWEICLOUD_SDK_AK HUAWEICLOUD_SDK_SK
hcloud configure delete --cli-profile=keys-operator
hcloud configure delete --cli-profile=keys-deployer
```

To remove WeiStack too, follow the end of the web-app guide's
[step 11](../web-app/README.md#11-tear-down).

Empty the bucket first: OBS refuses to delete a bucket that holds objects.
The KMS key waits 7 days before it is deleted, as on Huawei Cloud, so each
stack's key alias gets a random suffix.

## Test every change in CI

[`ci/keys-and-secrets.yml`](ci/keys-and-secrets.yml) runs this guide on
every pull request: WeiStack starts inside the job with `-iam=enforce
-lan`, and [`test.sh`](test.sh) runs steps 3 to 10 and 12. Copy it to
`.github/workflows/` in the repository that holds these files.

To run it on the workstation instead, wait until after step 12: it uses
the same names, and destroys everything at the end. Load the
administrator's keys as in [step 3](#load-the-administrators-keys), then:

```bash
ADMIN_AK="$HW_ACCESS_KEY" ADMIN_SK="$HW_SECRET_KEY" ./test.sh
```

It takes about three minutes and ends with `PASS`.

## When something goes wrong

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Failed to connect to ... port 8781` | WeiStack is not running, or `CLOUD` is wrong | `systemctl status weistack` on the cloud machine; `echo $CLOUD` |
| `use.sh: no secrets/deployer.csv` | step 3 did not finish, or you are in another folder | `cd ~/weistack/examples/keys-and-secrets`; run step 3 |
| `Error fetching Auth credentials from ECS Metadata API` from Terraform | this shell has no keys | step 3: load the administrator's keys; later steps: `. ./use.sh deployer` |
| `direct: command not found`, or Terraform asks for `var.project_id` | a new terminal | [run its settings again](#if-you-close-the-workstations-terminal), then `. ./use.sh deployer` |
| `Apply cancelled.` | Terraform got something other than `yes` | run the same command again, and type `yes` |
| `KPS.6004` for a key pair that exists | its scope is `user`: only its creator sees it | create it with `scope = "account"` |
| a second plan replaces the key pair | `scope = "domain"` in Terraform | Terraform's name for it is `account` |
| `Ecs.0314` creating the server | the key pair does not exist in that project | create it first; reference `huaweicloud_kps_keypair.<name>.name` |
| `CSMS.0302` reading a value | the caller lacks `csms:secretVersion:get` or `kms:dek:decrypt` | grant both, as the app's policy does |
| `DEW KeypairFullAccess` not found | WeiStack is older than this guide needs | [upgrade](#upgrade-a-service-you-already-have) |
| `Authentication failed` in step 3 | the administrator's keys are not this WeiStack's | [load them again](#load-the-administrators-keys) |
| `BucketAlreadyOwnedByYou` on a second run | an earlier teardown stopped at a bucket that still held objects | empty it and run `terraform destroy` again |
| a script thinks a KooCLI call worked | KooCLI exits 0 on API errors | check its output for `error_code` |

## Not in this stack yet

- **SSH to the bastion.** No virtual machine boots, so the key pair is
  checked by fingerprint, not by logging in.
- **Rotating with a function.** CSMS's automatic rotation (`RotateSecret`)
  calls FunctionGraph, which WeiStack does not emulate. Rotate from a job,
  as step 7 does.
