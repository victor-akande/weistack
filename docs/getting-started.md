# Getting started

This guide takes you from a fresh clone to Huawei's own Terraform provider
creating resources in WeiStack, in about ten minutes. Each step can be pasted
as it is.

You need Git, Go 1.26 or later, and Make. Step 4 also uses Terraform, and
the snippets use `curl` and `python3`.

## 1. Build

```bash
git clone https://github.com/victor-akande/weistack.git
cd weistack
make build
./bin/weistack version
```

On Windows PowerShell:

```powershell
git clone https://github.com/victor-akande/weistack.git
cd weistack
go build -o bin\weistack.exe ./cmd/weistack
.\bin\weistack.exe version
```

`make` on its own lists every target. The binary in `bin/` has no
dependencies: copy it anywhere.

## 2. Start it

```bash
./bin/weistack
```

On Windows PowerShell:

```powershell
.\bin\weistack.exe
```

At a terminal, WeiStack prints readable logs and a short banner:

```
  WeiStack v0.1.0 is ready on http://127.0.0.1:8780

    Project ID    342f3054dce5eea9034ea3a9858b7f83  (new on every start; -persist keeps it)
    Admin keys    HPUA...  (secret: weistack credentials)
    As a proxy    export HTTPS_PROXY=http://127.0.0.1:8780
    Trust its CA  curl -o weistack-ca.pem http://127.0.0.1:8780/_weistack/ca
    ...
```

On Windows the banner prints the PowerShell form of the same commands
(`$env:HTTPS_PROXY = ...`, `Invoke-WebRequest ... -OutFile`,
`Import-Certificate ... -CertStoreLocation Cert:\CurrentUser\Root`).

The banner shows the administrator's access key but never its secret, so a
pasted or screenshotted banner gives nothing away. `weistack credentials`
prints both.

Every request a client makes names a **project ID**. Without `-persist`, a
new one is generated at every start, so fetch it again after a restart (see
[step 5](#5-keep-state-across-restarts)).

Leave WeiStack running and open a second terminal.

## 3. Create something with curl

Every service is reachable under a path prefix, with no DNS or certificate
set-up:

```bash
PROJECT=$(curl -s http://localhost:8780/_weistack/services | python3 -c 'import json,sys; print(json.load(sys.stdin)["project_id"])')
curl -s -X POST http://localhost:8780/vpc/v1/$PROJECT/vpcs -d '{"vpc": {"name": "my-first-vpc", "cidr": "192.168.0.0/16"}}'
```

On Windows PowerShell:

```powershell
$PROJECT = (Invoke-RestMethod http://localhost:8780/_weistack/services).project_id
Invoke-RestMethod -Method Post -Uri "http://localhost:8780/vpc/v1/$PROJECT/vpcs" -ContentType 'application/json' -Body '{"vpc": {"name": "my-first-vpc", "cidr": "192.168.0.0/16"}}' | ConvertTo-Json -Depth 10
```

The new VPC is `CREATING`. A couple of seconds later it is `OK`, as in the
cloud:

```bash
curl -s http://localhost:8780/vpc/v1/$PROJECT/vpcs
```

On Windows PowerShell:

```powershell
Invoke-RestMethod "http://localhost:8780/vpc/v1/$PROJECT/vpcs" | ConvertTo-Json -Depth 10
```

For a whole stack built this way, and its PowerShell pitfalls, follow
[the Windows PowerShell example](../examples/windows-powershell/README.md).

WeiStack accepts any credentials and unsigned requests. The paths are those
of the real APIs: see the coverage page of each service in
[docs/services](services).

## 4. Use Huawei's Terraform provider

Real tools keep Huawei Cloud's real endpoints and reach WeiStack as an HTTPS
proxy. Nothing is configured per service, and a service WeiStack does not
emulate fails instead of reaching the real cloud.

```bash
mkdir -p ~/weistack-tf && cd ~/weistack-tf
cat > main.tf <<'EOF'
terraform {
  required_providers {
    huaweicloud = {
      source  = "huaweicloud/huaweicloud"
      version = "1.100.0"
    }
  }
}

variable "project_id" { type = string }

provider "huaweicloud" {
  region     = "ap-southeast-1"
  access_key = "any-access-key"
  secret_key = "any-secret-key"
  project_id = var.project_id
  # After v0.1.1 the provider finds the account through WeiStack's IAM, so
  # no domain_id is needed. With v0.1.x, add any 32 hex characters:
  # domain_id = "fedcba9876543210fedcba9876543210"

  skip_check_website_type = true
  skip_check_upgrade      = true
  max_retries             = 0
}

resource "huaweicloud_vpc" "app" {
  name = "app-vpc"
  cidr = "10.10.0.0/16"
}

resource "huaweicloud_vpc_subnet" "app" {
  name       = "app-subnet"
  cidr       = "10.10.1.0/24"
  gateway_ip = "10.10.1.1"
  vpc_id     = huaweicloud_vpc.app.id
}

resource "huaweicloud_obs_bucket" "assets" {
  bucket = "my-app-assets"
}
EOF
```

On Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\weistack-tf" | Out-Null
cd "$HOME\weistack-tf"
@'
terraform {
  required_providers {
    huaweicloud = {
      source  = "huaweicloud/huaweicloud"
      version = "1.100.0"
    }
  }
}

variable "project_id" { type = string }

provider "huaweicloud" {
  region     = "ap-southeast-1"
  access_key = "any-access-key"
  secret_key = "any-secret-key"
  project_id = var.project_id
  # After v0.1.1 the provider finds the account through WeiStack's IAM, so
  # no domain_id is needed. With v0.1.x, add any 32 hex characters:
  # domain_id = "fedcba9876543210fedcba9876543210"

  skip_check_website_type = true
  skip_check_upgrade      = true
  max_retries             = 0
}

resource "huaweicloud_vpc" "app" {
  name = "app-vpc"
  cidr = "10.10.0.0/16"
}

resource "huaweicloud_vpc_subnet" "app" {
  name       = "app-subnet"
  cidr       = "10.10.1.0/24"
  gateway_ip = "10.10.1.1"
  vpc_id     = huaweicloud_vpc.app.id
}

resource "huaweicloud_obs_bucket" "assets" {
  bucket = "my-app-assets"
}
'@ | Set-Content -Path main.tf
```

WeiStack answers for `*.myhuaweicloud.com` with certificates from its own
certificate authority. Trust it, and route Terraform through WeiStack:

```bash
curl -s -o ~/weistack-ca.pem http://localhost:8780/_weistack/ca
export SSL_CERT_FILE=~/weistack-ca.pem HTTPS_PROXY=http://127.0.0.1:8780 TF_VAR_project_id=$PROJECT
```

On Windows PowerShell:

```powershell
Invoke-WebRequest -UseBasicParsing -Uri http://localhost:8780/_weistack/ca -OutFile "$HOME\weistack-ca.pem"
Import-Certificate -FilePath "$HOME\weistack-ca.pem" -CertStoreLocation Cert:\CurrentUser\Root
$env:SSL_CERT_FILE = "$HOME\weistack-ca.pem"
$env:HTTPS_PROXY = "http://127.0.0.1:8780"
$env:TF_VAR_project_id = $PROJECT
```

The CA is created once and kept (in `~/.config/weistack/tls`), so the file
stays valid across restarts. Instead of trusting it, you can add
`insecure = true` to the provider block.

The Huawei Cloud provider download is large and can take several minutes on a
slow link. To download it once and reuse it across directories, set a plugin
cache before `terraform init`:

```bash
mkdir -p ~/.terraform.d/plugin-cache
export TF_PLUGIN_CACHE_DIR=~/.terraform.d/plugin-cache
```

On Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\.terraform.d\plugin-cache" | Out-Null
$env:TF_PLUGIN_CACHE_DIR = "$HOME\.terraform.d\plugin-cache"
```

```bash
terraform init      # the provider download passes through WeiStack untouched
terraform apply
terraform plan      # "No changes": what WeiStack reports matches what was written
terraform destroy
```

On Windows PowerShell:

```powershell
terraform init      # the provider download passes through WeiStack untouched
terraform apply
terraform plan      # "No changes": what WeiStack reports matches what was written
terraform destroy
```

Other clients work the same way: see [connecting clients](clients.md) for
the Go and Python SDKs, the OBS SDKs, the AWS CLI and KooCLI.

## 5. Keep state across restarts

```bash
./bin/weistack -persist
```

On Windows PowerShell:

```powershell
.\bin\weistack.exe -persist
```

State, object data and the project ID now live in
`~/.local/share/weistack` (`-data-dir` changes it) and survive a restart.
Work that was in progress when WeiStack stopped, such as a server still
being created, finishes after the next start.

Data kept by one release opens in every later one, which upgrades it on
start. To keep a copy, or move the data to another machine:

```bash
./bin/weistack backup weistack.tar.gz             # while WeiStack runs, or after it stops
./bin/weistack restore weistack.tar.gz -data-dir ~/weistack-restored
./bin/weistack -persist -data-dir ~/weistack-restored
```

On Windows PowerShell:

```powershell
.\bin\weistack.exe backup weistack.tar.gz             # while WeiStack runs, or after it stops
.\bin\weistack.exe restore weistack.tar.gz -data-dir "$HOME\weistack-restored"
.\bin\weistack.exe -persist -data-dir "$HOME\weistack-restored"
```

A backup holds the database as of one moment, object data, the project
ID, the account and, unless `-vault-key-file` keeps it elsewhere, the key
that seals stored secrets: keep it as private as the data directory.
`restore` writes only into a missing or empty directory, and refuses a
backup made by a newer release. With `-persist`, `/_weistack/reset` first
keeps a backup in `backups/` in the data directory (the newest three are
kept), so a reset can be undone with `restore`.

- **A backup is whole or fails.** Objects can change while it is made: it
  holds them as they were when it began. If the data of a stored object is
  missing on disk, the backup fails and names the object. Delete it or upload
  it again first, or pass `-allow-missing`: the backup then has the rest, and
  names what it lacks, as `restore` does. A reset keeps such a backup too, and
  its answer says so. One backup is made at a time.
- **A damaged backup is refused.** `restore` checks the whole archive before
  the data directory appears. If it says that the backup is damaged or cut
  off, copy the archive again, or use another one.
- **Approval rules do not move with a backup.** They are kept in the TLS
  directory, and no backup holds them. If you use [approvals](approvals.md),
  apply your rules again on the new machine, before anybody uses it:
  `weistack approvals rules apply FILE`. Without them, no call waits for a
  person. `restore` reminds you.
- **A restore that was stopped** (by `kill -9` or a power cut) can leave a
  directory such as `.weistack-restored.restoring-123` beside the data
  directory. The next `restore` to the same place names it. Remove it
  yourself: it can hold the vault key.

WeiStack refuses to start on a data directory other users can write to
(`chmod go-w` it); in a container it only warns.

## Tips

- **Faster iteration:** resources take 2 seconds to become ready, as in the
  cloud. `-lifecycle-delay 0` makes every transition instant.
- **Start over:** `curl -X POST http://localhost:8780/_weistack/reset` wipes
  everything; with `-persist` it keeps a backup first.
- **See everything:** `curl http://localhost:8780/_weistack/state` dumps every
  stored resource.
- **Docker:** `docker compose up --build` runs the image with `/data` as a
  volume.
- **All options:** `./bin/weistack -h`, or the tables in
  [Configuration](configuration.md).
