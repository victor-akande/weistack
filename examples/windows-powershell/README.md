# Example: a bookshop's staging cloud, built from Windows PowerShell

Larkspur Books sells second-hand books online. Their operations engineer
works on a Windows laptop. Before the shop moves to Huawei Cloud, they
want a staging copy of the whole stack, built and torn down from
PowerShell with the same API calls they will make against the real
cloud, and no Linux machine, Docker or cloud account.

This guide builds that stack on WeiStack, command by command, in
**Windows PowerShell 5.1**, which comes with every Windows 10, Windows 11
and Windows Server. It also runs in PowerShell 7. Every command is plain
PowerShell (`Invoke-RestMethod`) against Huawei Cloud's documented APIs,
so nothing else needs installing.

You do not need to know WeiStack, Huawei Cloud or much PowerShell. Paste
each block as it is, in order, and compare what you see with what the
guide shows. IDs, dates and some addresses will differ on your machine.

WeiStack emulates Huawei Cloud's APIs: every resource below is created,
tracked and reported as Huawei Cloud would. No virtual machine boots and
no database serves queries, so this is the stack's control plane, the
part scripts, SDKs and Terraform talk to.

## Before you start

**You need** a Windows 10, Windows 11 or Windows Server computer with an
internet connection for step 1. You do not need administrator rights, a
cloud account or any other tool. On Linux or macOS, follow the
[web-app example](../web-app/README.md) instead.

**It takes** about 15 minutes. It costs nothing: no request leaves your
computer after the download.

**You use two PowerShell windows.** Terminal 1 runs WeiStack. Terminal 2 is
where you paste everything else.

**To paste a block:** copy all of it, right-click in the PowerShell window,
and press Enter. If the prompt shows `>>`, press Enter once more.

### Words used here

| Word | What it means |
| --- | --- |
| API | the web address and message format a program uses to ask the cloud for something |
| Region, zone | a region is a place where the cloud has data centres; a zone is one part of it |
| Project | the part of your account, in one region, that holds your resources |
| VPC, subnet | a VPC is a private network in the cloud; a subnet is a range of addresses inside it |
| Security group | a firewall: the list of who may connect to a server, and on which port |
| ECS server | a virtual machine in the cloud |
| RDS | a database the cloud runs for you |
| EIP | a public internet address you can attach to something |
| Load balancer (ELB) | shares visitors between several servers |
| NAT gateway | lets servers without a public address reach the internet; an SNAT rule says which subnet may use it |
| KMS key | a key the cloud keeps and uses to encrypt your data |
| CSMS secret | a password or token the cloud stores encrypted |
| OBS bucket | a named place to store files, called objects |
| SMN topic | a channel that sends a message to everyone who subscribed |
| CTS | the cloud's record of who changed what |
| IAM, access key | IAM decides who may do what; an access key is a public ID and a secret that sign requests |

## What you build

```text
               internet
                  │
           EIP (load balancer)               EIP (NAT, outbound only)
                  │                                  │
 ┌─ VPC larkspur 10.10.0.0/16 ──────────────────────────────────────────┐
 │                │                                  │                  │
 │  ┌─ subnet web 10.10.1.0/24 ──────────────────────┴───────────────┐  │
 │  │  load balancer :80 ──► larkspur-web-0001, larkspur-web-0002    │  │
 │  │  security group larkspur-web: HTTP from anywhere                │  │
 │  └────────────────────────────────────────────────────────────────┘  │
 │  ┌─ subnet db 10.10.2.0/24 ───────────────────────────────────────┐  │
 │  │  PostgreSQL 16 (RDS), disk encrypted with the shop's KMS key    │  │
 │  │  security group larkspur-db: 5432 from larkspur-web only        │  │
 │  └────────────────────────────────────────────────────────────────┘  │
 └──────────────────────────────────────────────────────────────────────┘
   KMS key larkspur/data   encrypts the database disk and its password
   CSMS secret             the database password, never on disk
   OBS bucket              book covers
   SMN topic               alerts for the on-call engineer
   CTS                     the audit trail of everything above
```

| Step | What | Services |
| --- | --- | --- |
| [1](#1-start-weistack) | Start WeiStack | |
| [2](#2-open-a-session) | Open a session and define three helpers | |
| [3](#3-the-network) | The network | VPC |
| [4](#4-the-firewalls) | The firewalls | VPC security groups |
| [5](#5-the-database-password) | The database password | KMS, CSMS |
| [6](#6-the-database) | The database | RDS |
| [7](#7-book-covers) | Book covers | OBS |
| [8](#8-the-web-servers) | The web servers | KPS, IMS, ECS |
| [9](#9-the-load-balancer) | The load balancer | EIP, ELB |
| [10](#10-outbound-internet) | Outbound internet | EIP, NAT |
| [11](#11-alerts) | Alerts | SMN |
| [12](#12-review-and-audit) | Review and audit | CTS |
| [13](#13-lock-it-down) | Lock it down: every request signed | IAM |
| [14](#14-tear-it-down) | Tear it down | all of them |

## 1. Start WeiStack

Open **PowerShell** (press Start, type `powershell`, press Enter). This
window is **terminal 1**.

This block downloads the Windows release, checks that the file is the one
the project published, and unpacks it to `weistack` in your home folder.
It then removes the "downloaded from the internet" mark Windows puts on
it, so it runs without a prompt:

<!-- ci: skip -->
```powershell
$Version = '0.7.1'
$Name = "weistack_${Version}_windows_amd64.zip"
$Zip = Join-Path $env:TEMP $Name
$Release = "https://github.com/victor-akande/weistack/releases/download/v$Version"
$ProgressPreference = 'SilentlyContinue'   # the progress bar slows PowerShell 5.1 down
Invoke-WebRequest "$Release/$Name" -OutFile $Zip -UseBasicParsing
Invoke-WebRequest "$Release/checksums.txt" -OutFile "$Zip.checksums.txt" -UseBasicParsing
$Line = Get-Content "$Zip.checksums.txt" | Where-Object { $_.EndsWith("  $Name") }
if ($Line -and $Line.Split(' ')[0] -eq (Get-FileHash $Zip -Algorithm SHA256).Hash) {
    Expand-Archive $Zip -DestinationPath "$HOME\weistack" -Force
    Get-ChildItem "$HOME\weistack" -Recurse | Unblock-File
    & "$HOME\weistack\weistack.exe" version
} else { 'The download is damaged: run this block again' }
```

It prints the version, starting with `weistack v0.7.1`.

Now start WeiStack, keeping its data in its own folder so the staging
stack survives a restart:

<!-- ci: skip -->
```powershell
cd "$HOME\weistack"
.\weistack.exe -persist -data-dir "$env:LOCALAPPDATA\larkspur-staging"
```

PowerShell only runs programs from the current folder when you say so,
hence `.\weistack.exe`, not `weistack.exe`. WeiStack prints a banner that
starts like this, then one line for every request it serves:

```text
  WeiStack v0.7.1 is ready on http://127.0.0.1:8780
```

The prompt does not come back while WeiStack runs: leave this window open. If Windows Defender Firewall asks,
allow it on private networks only, or cancel: this guide only uses
`127.0.0.1`.

## 2. Open a session

Open a **second PowerShell window**: this is **terminal 2**. Everything
from here on goes there, unless the guide says terminal 1.

Ask WeiStack for its project ID, the ID every Huawei Cloud API path
carries:

```powershell
$ErrorActionPreference = 'Stop'
$Ws = 'http://127.0.0.1:8780'
$Info = Invoke-RestMethod "$Ws/_weistack/services" -UseBasicParsing
$Project = $Info.project_id
$Region = $Info.region
$Az = "${Region}a"
"Project $Project in $Region, zone $Az"
```

```text
Project 01b83a99cbf7e7db80ba150e4b7e91c3 in ap-southeast-1, zone ap-southeast-1a
```

`/_weistack/services` is WeiStack's own endpoint. Everything after this
uses Huawei Cloud's APIs, reached at `$Ws/{service}/...`: `/vpc/v1/...`
goes to VPC, `/ecs/v1/...` to ECS, and so on. On Huawei Cloud the same
path goes to `https://vpc.$Region.myhuaweicloud.com/v1/...`.

Three helpers keep the commands short. `Invoke-Ws` sends one request
with a JSON body and, when a call fails, says which call and why.
`Wait-Until` polls until a resource is ready, since Huawei Cloud
creates many resources in the background. `Test-Gone` says whether a
deleted resource has gone.

```powershell
function Invoke-Ws {
    param([string]$Method = 'GET', [Parameter(Mandatory = $true)][string]$Path, $Body)
    $request = @{ Method = $Method; Uri = "$Ws$Path"; UseBasicParsing = $true; Headers = @{} }
    $bytes = [byte[]]@()
    if ($null -ne $Body) {
        # UTF-8 bytes: PowerShell 5.1 would send a string as ISO-8859-1.
        $bytes = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 10 -Compress))
        $request.Body = $bytes
        $request.ContentType = 'application/json'
    }
    if (Get-Command Add-Signature -ErrorAction SilentlyContinue) {
        $request.Headers = Add-Signature -Method $Method -Uri $request.Uri -Body $bytes
        # PowerShell 7 refuses Huawei's Authorization format unless told not to check it.
        if ($PSVersionTable.PSVersion.Major -ge 6) { $request.SkipHeaderValidation = $true }
    }
    try {
        Invoke-RestMethod @request
    } catch {
        $status = 0
        if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
        $detail = if ($_.ErrorDetails) { $_.ErrorDetails.Message } else { $_.Exception.Message }
        throw "$Method $Path failed ($status): $detail"
    }
}

function Wait-Until([scriptblock]$Condition, [string]$What, [int]$Seconds = 120) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Condition)) {
        if ((Get-Date) -gt $deadline) { throw "Timed out waiting for $What" }
        Start-Sleep -Seconds 2
    }
    "$What is ready"
}

function Test-Gone([string]$Path) {
    try { Invoke-Ws -Path $Path | Out-Null; $false }
    catch { if ("$_" -match '\(404\)') { $true } else { throw } }
}
```

This block prints nothing: it only defines the helpers. `Add-Signature`
does not exist yet, so requests go unsigned: WeiStack
starts in `-iam=accept` mode, which takes any request. Step 13 turns on
the checks Huawei Cloud makes and adds the signature.

Last, the administrator's keys. The banner in terminal 1 showed the access
key, but not its secret. `weistack credentials -powershell` prints both as
PowerShell, so they go straight into this session's environment, and only
this session's:

```powershell
& "$HOME\weistack\weistack.exe" credentials -powershell | Out-String | Invoke-Expression
"Acting as $env:HUAWEICLOUD_SDK_AK"
```

It prints where the keys came from, then `Acting as` and the access key's
ID, 20 letters and digits. The secret is never shown.

Step 7 signs with them from the start, as Huawei's OBS requires; step 13
signs everything else.

## 3. The network

One VPC, with a subnet for the web tier and one for the database:

```powershell
$Vpc = (Invoke-Ws POST "/vpc/v1/$Project/vpcs" @{
    vpc = @{ name = 'larkspur'; cidr = '10.10.0.0/16'; description = 'Larkspur Books staging' }
}).vpc

$WebSubnet = (Invoke-Ws POST "/vpc/v1/$Project/subnets" @{
    subnet = @{ name = 'larkspur-web'; cidr = '10.10.1.0/24'; gateway_ip = '10.10.1.1'
                vpc_id = $Vpc.id; availability_zone = $Az }
}).subnet
$DbSubnet = (Invoke-Ws POST "/vpc/v1/$Project/subnets" @{
    subnet = @{ name = 'larkspur-db'; cidr = '10.10.2.0/24'; gateway_ip = '10.10.2.1'
                vpc_id = $Vpc.id; availability_zone = $Az }
}).subnet

foreach ($s in $WebSubnet, $DbSubnet) {
    Wait-Until { (Invoke-Ws -Path "/vpc/v1/$Project/subnets/$($s.id)").subnet.status -eq 'ACTIVE' } "subnet $($s.name)"
}
```

```text
subnet larkspur-web is ready
subnet larkspur-db is ready
```

A new subnet reports `UNKNOWN` until it is `ACTIVE`, as on Huawei Cloud,
which is why the loop waits. Each subnet has two IDs: `id`, which VPC
APIs use, and `neutron_subnet_id`, which the load balancer uses in step 9.

## 4. The firewalls

Two security groups. The web servers take HTTP from anywhere; the
database takes PostgreSQL connections only from members of the web group,
whatever their address:

```powershell
$SgWeb = (Invoke-Ws POST "/vpc/v3/$Project/vpc/security-groups" @{
    security_group = @{ name = 'larkspur-web'; description = 'web servers' }
}).security_group
$SgDb = (Invoke-Ws POST "/vpc/v3/$Project/vpc/security-groups" @{
    security_group = @{ name = 'larkspur-db'; description = 'database' }
}).security_group

Invoke-Ws POST "/vpc/v3/$Project/vpc/security-group-rules" @{
    security_group_rule = @{ security_group_id = $SgWeb.id; direction = 'ingress'; protocol = 'tcp'
                             multiport = '80'; remote_ip_prefix = '0.0.0.0/0'; description = 'HTTP' }
} | Out-Null
Invoke-Ws POST "/vpc/v3/$Project/vpc/security-group-rules" @{
    security_group_rule = @{ security_group_id = $SgDb.id; direction = 'ingress'; protocol = 'tcp'
                             multiport = '5432'; remote_group_id = $SgWeb.id; description = 'PostgreSQL from web' }
} | Out-Null
```

This block prints nothing in terminal 2 when it works; an error would be
red. Watch terminal 1: `CreateSecurityGroup` answers `201`. Huawei's console
and SDKs first make a dry run, which answers `202`, so you may see both
when you use them.

## 5. The database password

A KMS key for the shop's data, and the database password generated here
and kept only in Cloud Secret Management Service (CSMS), encrypted with
that key. It is never written to a file:

```powershell
$KeyId = (Invoke-Ws POST "/kms/v1.0/$Project/kms/create-key" @{
    key_alias = 'larkspur/data'; key_description = 'Larkspur Books data'
}).key_info.key_id

$Bytes = New-Object byte[] 18
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($Bytes)
$Password = 'Lk-' + [Convert]::ToBase64String($Bytes).Replace('+', 'x').Replace('/', 'y') + '9!'

Invoke-Ws POST "/kms/v1/$Project/secrets" @{
    name = 'larkspur-db-password'; secret_string = $Password; kms_key_id = $KeyId
    description = 'RDS master password'
} | Out-Null
Remove-Variable Password, Bytes
```

This block prints nothing when it works.

CSMS lives under KMS's endpoint, so its paths start with `/kms/v1/`,
while KMS's own start with `/kms/v1.0/`. Anyone who needs the password
asks CSMS for it, as the database step does now.

## 6. The database

PostgreSQL 16 in the database subnet, behind its firewall, its disk
encrypted with the shop's key, backed up every night:

```powershell
$DbFlavor = (Invoke-Ws -Path "/rds/v3/$Project/flavors/PostgreSQL?version_name=16").flavors[0]

$Rds = Invoke-Ws POST "/rds/v3/$Project/instances" @{
    name = 'larkspur-db'
    datastore = @{ type = 'PostgreSQL'; version = '16' }
    flavor_ref = $DbFlavor.spec_code
    volume = @{ type = 'CLOUDSSD'; size = 40 }
    region = $Region; availability_zone = $Az
    vpc_id = $Vpc.id; subnet_id = $DbSubnet.id; security_group_id = $SgDb.id
    port = '5432'
    password = (Invoke-Ws -Path "/kms/v1/$Project/secrets/larkspur-db-password/versions/latest").version.secret_string
    disk_encryption_id = $KeyId
    backup_strategy = @{ start_time = '02:00-03:00'; keep_days = 7 }
}
$DbId = $Rds.instance.id
Wait-Until { (Invoke-Ws -Path "/rds/v3/$Project/instances?id=$DbId").instances[0].status -eq 'ACTIVE' } 'the database' 300
```

After a few seconds:

```text
the database is ready
```

The create call answers at once with a `job_id`; the instance builds in
the background, as on Huawei Cloud. `Wait-Until` checks the instance
itself. `GET /rds/v3/$Project/jobs?id=<job_id>` would follow the job.

## 7. Book covers

A bucket for the covers, one uploaded and read back.

Huawei's OBS takes only signed requests: its own signature, an
HMAC-SHA1 over the method, the content type, the date and the bucket and
object. One function signs and sends them:

```powershell
function Invoke-Obs {
    param([string]$Method, [string]$Resource, [string]$InFile, [string]$ContentType = '', [string]$OutFile)
    $date = [DateTime]::UtcNow.ToString('r')
    $toSign = "$Method`n`n$ContentType`n`nx-obs-date:$date`n$Resource"
    $hmac = New-Object Security.Cryptography.HMACSHA1
    $hmac.Key = [Text.Encoding]::UTF8.GetBytes($env:HUAWEICLOUD_SDK_SK)
    $signature = [Convert]::ToBase64String($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($toSign)))
    $request = @{ Method = $Method; Uri = "$Ws/obs$Resource"; UseBasicParsing = $true
                  Headers = @{ 'x-obs-date' = $date; 'Authorization' = "OBS $($env:HUAWEICLOUD_SDK_AK):$signature" } }
    if ($InFile) { $request.InFile = $InFile; $request.ContentType = $ContentType }
    if ($OutFile) { $request.OutFile = $OutFile }
    if ($PSVersionTable.PSVersion.Major -ge 6) { $request.SkipHeaderValidation = $true }
    Invoke-WebRequest @request
}

$Bucket = 'larkspur-covers-' + $Project.Substring(0, 8)
Invoke-Obs PUT "/$Bucket" | Out-Null

$Cover = Join-Path $env:TEMP 'the-hobbit.txt'
[IO.File]::WriteAllText($Cover, 'Cover art for The Hobbit, 1937 first edition', (New-Object Text.UTF8Encoding $false))
Invoke-Obs PUT "/$Bucket/covers/the-hobbit.txt" -InFile $Cover -ContentType 'text/plain' | Out-Null

$Back = Join-Path $env:TEMP 'the-hobbit.back.txt'
Invoke-Obs GET "/$Bucket/covers/the-hobbit.txt" -OutFile $Back
if ((Get-FileHash $Cover).Hash -ne (Get-FileHash $Back).Hash) { throw 'The cover came back different' }
'Cover stored and read back intact'
```

```text
Cover stored and read back intact
```

OBS speaks XML, not JSON, so these are `Invoke-WebRequest` calls. The
file is written as UTF-8 **without** a byte-order mark on purpose:
`Set-Content -Encoding UTF8` in PowerShell 5.1 adds one, and the bytes
you upload are then not the text you meant.

Signing matters here even while WeiStack accepts anything: a bucket
belongs to whoever created it, and an unsigned request is nobody's. A
bucket made without a key would be out of the account's reach once step
13 turns the checks on.

## 8. The web servers

A key pair for SSH, kept by Key Pair Service (KPS), then two web servers
from Huawei's public Ubuntu image, created in one call:

```powershell
Invoke-Ws POST "/kms/v3/$Project/keypairs" @{
    keypair = @{ name = 'larkspur-ops'; type = 'ssh'; scope = 'user' }
} | Out-Null

$Image = (Invoke-Ws -Path '/ims/v2/cloudimages?name=Ubuntu%2022.04%20server%2064bit').images[0]
$Flavor = (Invoke-Ws -Path "/ecs/v1/$Project/cloudservers/flavors?availability_zone=$Az").flavors |
    Where-Object { $_.name -eq 's6.medium.2' }

$ServerIds = (Invoke-Ws POST "/ecs/v1/$Project/cloudservers" @{
    server = @{
        name = 'larkspur-web'; count = 2; isAutoRename = 'true'
        imageRef = $Image.id; flavorRef = $Flavor.id
        vpcid = $Vpc.id; nics = @(@{ subnet_id = $WebSubnet.id })
        security_groups = @(@{ id = $SgWeb.id })
        availability_zone = $Az; key_name = 'larkspur-ops'
        root_volume = @{ volumetype = 'GPSSD'; size = 40 }
    }
}).serverIds

$Servers = foreach ($id in $ServerIds) {
    Wait-Until { (Invoke-Ws -Path "/ecs/v1/$Project/cloudservers/$id").server.status -eq 'ACTIVE' } "server $id" | Out-Null
    $s = (Invoke-Ws -Path "/ecs/v1/$Project/cloudservers/$id").server
    # addresses is keyed by network; each holds a list of addresses.
    $ip = @($s.addresses.PSObject.Properties | ForEach-Object { $_.Value } | Where-Object { $_.version -eq 4 })[0].addr
    [pscustomobject]@{ Name = $s.name; Id = $s.id; Ip = $ip }
}
$Servers | Format-Table
```

```text
Name              Id                                   Ip
----              --                                   --
larkspur-web-0001 97f51233-63bb-4a01-8a52-667b02878e2b 10.10.1.2
larkspur-web-0002 c3ffeabd-3f13-40eb-a445-1b60a88ffb25 10.10.1.3
```

With `count = 2` and `isAutoRename`, ECS names them `larkspur-web-0001`
and `larkspur-web-0002`. The answer carries only their IDs
(`serverIds`); the loop reads each one back for its address.

## 9. The load balancer

A public IP, a dedicated load balancer holding it, a listener on port 80,
and the two servers behind it, checked every five seconds:

```powershell
$LbEip = (Invoke-Ws POST "/vpc/v1/$Project/publicips" @{
    publicip = @{ type = '5_bgp' }
    bandwidth = @{ name = 'larkspur-web'; share_type = 'PER'; size = 10 }
}).publicip
Wait-Until { (Invoke-Ws -Path "/vpc/v1/$Project/publicips/$($LbEip.id)").publicip.status -eq 'DOWN' } 'the load balancer''s EIP' | Out-Null

$L7Flavor = (Invoke-Ws -Path "/elb/v3/$Project/elb/flavors?type=L7").flavors[0]
$Lb = (Invoke-Ws POST "/elb/v3/$Project/elb/loadbalancers" @{
    loadbalancer = @{
        name = 'larkspur-lb'; vpc_id = $Vpc.id
        vip_subnet_cidr_id = $WebSubnet.neutron_subnet_id
        availability_zone_list = @($Az); l7_flavor_id = $L7Flavor.id
        publicip_ids = @($LbEip.id)
    }
}).loadbalancer
Wait-Until { (Invoke-Ws -Path "/elb/v3/$Project/elb/loadbalancers/$($Lb.id)").loadbalancer.provisioning_status -eq 'ACTIVE' } 'the load balancer' | Out-Null

$Listener = (Invoke-Ws POST "/elb/v3/$Project/elb/listeners" @{
    listener = @{ name = 'larkspur-http'; protocol = 'HTTP'; protocol_port = 80; loadbalancer_id = $Lb.id }
}).listener
$Pool = (Invoke-Ws POST "/elb/v3/$Project/elb/pools" @{
    pool = @{ name = 'larkspur-web'; protocol = 'HTTP'; lb_algorithm = 'ROUND_ROBIN'; listener_id = $Listener.id }
}).pool
foreach ($s in $Servers) {
    Invoke-Ws POST "/elb/v3/$Project/elb/pools/$($Pool.id)/members" @{
        member = @{ name = $s.Name; address = $s.Ip; protocol_port = 80; subnet_cidr_id = $WebSubnet.neutron_subnet_id }
    } | Out-Null
}
$Monitor = (Invoke-Ws POST "/elb/v3/$Project/elb/healthmonitors" @{
    healthmonitor = @{ pool_id = $Pool.id; type = 'HTTP'; delay = 5; timeout = 3; max_retries = 3; url_path = '/health' }
}).healthmonitor

$Tree = (Invoke-Ws -Path "/elb/v3/$Project/elb/loadbalancers/$($Lb.id)/statuses").statuses.loadbalancer
"$($Tree.name): $($Tree.provisioning_status), members: " + (@($Tree.listeners[0].pools[0].members | ForEach-Object { $_.address }) -join ', ')
"The shop is at http://$((Invoke-Ws -Path "/vpc/v1/$Project/publicips/$($LbEip.id)").publicip.public_ip_address)"
```

```text
larkspur-lb: ACTIVE, members: 10.10.1.2, 10.10.1.3
The shop is at http://192.0.2.1
```

Do not open that address in a browser: no real server runs behind it.
WeiStack hands out addresses reserved for documentation.

The load balancer takes an EIP only once the EIP is `DOWN`, created but
unbound; before that it answers `ELB.8907` "The EIP is not ready". The
status tree (`/statuses`) is what the console's topology view draws.

## 10. Outbound internet

The web servers fetch updates through a NAT gateway with its own public
IP, so they need no public IP of their own:

```powershell
$NatEip = (Invoke-Ws POST "/vpc/v1/$Project/publicips" @{
    publicip = @{ type = '5_bgp' }
    bandwidth = @{ name = 'larkspur-nat'; share_type = 'PER'; size = 5 }
}).publicip
Wait-Until { (Invoke-Ws -Path "/vpc/v1/$Project/publicips/$($NatEip.id)").publicip.status -eq 'DOWN' } 'the NAT EIP' | Out-Null

$Nat = (Invoke-Ws POST "/nat/v2/$Project/nat_gateways" @{
    nat_gateway = @{ name = 'larkspur-nat'; router_id = $Vpc.id; internal_network_id = $WebSubnet.id; spec = '1' }
}).nat_gateway
Wait-Until { (Invoke-Ws -Path "/nat/v2/$Project/nat_gateways/$($Nat.id)").nat_gateway.status -eq 'ACTIVE' } 'the NAT gateway' | Out-Null

$Snat = (Invoke-Ws POST "/nat/v2/$Project/snat_rules" @{
    snat_rule = @{ nat_gateway_id = $Nat.id; network_id = $WebSubnet.id; floating_ip_id = $NatEip.id }
}).snat_rule
Wait-Until { (Invoke-Ws -Path "/nat/v2/$Project/snat_rules/$($Snat.id)").snat_rule.status -eq 'ACTIVE' } 'the SNAT rule'
```

```text
the SNAT rule is ready
```

`router_id` is the VPC's ID, a name kept from OpenStack.

## 11. Alerts

A topic for alerts, and the on-call engineer's address on it:

```powershell
$TopicUrn = (Invoke-Ws POST "/smn/v2/$Project/notifications/topics" @{
    name = 'larkspur-alerts'; display_name = 'Larkspur alerts'
}).topic_urn
Invoke-Ws POST "/smn/v2/$Project/notifications/topics/$TopicUrn/subscriptions" @{
    protocol = 'email'; endpoint = 'oncall@example.com'; remark = 'on-call engineer'
} | Out-Null
(Invoke-Ws -Path "/smn/v2/$Project/notifications/topics/$TopicUrn/subscriptions").subscriptions |
    Select-Object protocol, endpoint, status
```

```text
protocol endpoint           status
-------- --------           ------
email    oncall@example.com      0
```

No e-mail is sent. The topic URN, `urn:smn:<region>:<project>:larkspur-alerts`, goes into
the path as it is. Escaping its colons as `%3A` (as
`[uri]::EscapeDataString` does) works too from WeiStack v0.7.0. The new
subscription waits for the engineer to confirm it, as on Huawei Cloud
(`status` 0).

## 12. Review and audit

Everything the shop now runs, in one table:

```powershell
@(
    [pscustomobject]@{ Kind = 'VPC';            Name = $Vpc.name;      Id = $Vpc.id }
    [pscustomobject]@{ Kind = 'Subnet';         Name = $WebSubnet.name; Id = $WebSubnet.id }
    [pscustomobject]@{ Kind = 'Subnet';         Name = $DbSubnet.name; Id = $DbSubnet.id }
    [pscustomobject]@{ Kind = 'Database';       Name = 'larkspur-db';  Id = $DbId }
    [pscustomobject]@{ Kind = 'Load balancer';  Name = $Lb.name;       Id = $Lb.id }
    [pscustomobject]@{ Kind = 'NAT gateway';    Name = $Nat.name;      Id = $Nat.id }
    [pscustomobject]@{ Kind = 'KMS key';        Name = 'larkspur/data'; Id = $KeyId }
    [pscustomobject]@{ Kind = 'Bucket';         Name = $Bucket;        Id = '' }
) + @($Servers | ForEach-Object { [pscustomobject]@{ Kind = 'Server'; Name = $_.Name; Id = $_.Id } }) |
    Format-Table -AutoSize
```

The table has ten rows, each with an ID except the bucket:

```text
Kind          Name                     Id
----          ----                     --
VPC           larkspur                 6410f334-92ae-4c33-85c0-e89b474999d2
Subnet        larkspur-web             00c09e16-523c-4d1d-bb5a-247b33ac238d
...
Bucket        larkspur-covers-01b83a99
Server        larkspur-web-0001        97f51233-63bb-4a01-8a52-667b02878e2b
Server        larkspur-web-0002        c3ffeabd-3f13-40eb-a445-1b60a88ffb25
```

Cloud Trace Service (CTS) recorded every change. Count them by service,
then show the last five:

```powershell
$Traces = (Invoke-Ws -Path "/cts/v3/$Project/traces?trace_type=system&limit=200").traces
$Traces | Group-Object service_type | Sort-Object Count -Descending | Select-Object Count, Name
$Traces | Select-Object -First 5 @{ n = 'When'; e = { [DateTimeOffset]::FromUnixTimeMilliseconds($_.time).LocalDateTime } },
    service_type, trace_name, resource_name, code | Format-Table -AutoSize
```

```text
Count Name
----- ----
   10 VPC
    6 ELB
    4 DEW
...
When                  service_type trace_name     resource_name   code
----                  ------------ ----------     -------------   ----
12/24/2026 8:41:01 AM SMN          subscribe      larkspur-alerts 201
12/24/2026 8:41:01 AM SMN          createTopic    larkspur-alerts 201
...
```

DEW is the family KMS, CSMS and KPS belong to. Your counts can differ by
a few.

The password never appears in a trace or in terminal 1's log: WeiStack
hides secrets wherever they would be recorded.

## 13. Lock it down

So far WeiStack accepted any request. Huawei Cloud accepts only requests
signed with an access key, and so does WeiStack with `-iam=enforce`.

In **terminal 1**, stop WeiStack with **Ctrl+C**, then start it again,
checking every request. `-persist` keeps the whole stack:

<!-- ci: restart -iam=enforce -->
```powershell
.\weistack.exe -persist -data-dir "$env:LOCALAPPDATA\larkspur-staging" -iam=enforce
```

Wait for the banner to appear again. Then, in **terminal 2**, the same
call as before is now refused:

```powershell
try { Invoke-Ws -Path "/vpc/v1/$Project/vpcs" | Out-Null; throw 'An unsigned call was accepted' }
catch { if ("$_" -notmatch '\(401\)') { throw } ; "Refused, as on Huawei Cloud: $_" }
```

The answer starts like this:

```text
Refused, as on Huawei Cloud: GET /vpc/v1/01b83a99cbf7e7db80ba150e4b7e91c3/vpcs failed (401): ...
```

Huawei Cloud's API signature, `SDK-HMAC-SHA256`, is an HMAC over a
canonical form of the request; Huawei's SDKs compute it for you. In
PowerShell it takes one function. Define `Add-Signature`, and
`Invoke-Ws` starts signing every request with the keys from step 2:

```powershell
function Get-Hex([byte[]]$Bytes) { -join ($Bytes | ForEach-Object { $_.ToString('x2') }) }

function Add-Signature([string]$Method, [string]$Uri, [byte[]]$Body) {
    $u = [uri]$Uri
    $date = [DateTime]::UtcNow.ToString('yyyyMMdd\THHmmss\Z')
    # Each path segment escaped, with a trailing slash.
    $path = (($u.AbsolutePath.Split('/') | ForEach-Object { [uri]::EscapeDataString([uri]::UnescapeDataString($_)) }) -join '/')
    if (-not $path.EndsWith('/')) { $path += '/' }
    # The query: keys and values decoded ("+" is a space), sorted by key
    # then value in ordinal order, then each escaped.
    $query = ''
    if ($u.Query.Length -gt 1) {
        $pairs = @(foreach ($p in $u.Query.Substring(1).Split('&')) {
            $kv = $p.Split('=', 2)
            $v = if ($kv.Count -gt 1) { $kv[1] } else { '' }
            [pscustomobject]@{ K = [uri]::UnescapeDataString($kv[0].Replace('+', ' '))
                               V = [uri]::UnescapeDataString($v.Replace('+', ' ')) }
        })
        [Array]::Sort($pairs, [Comparison[object]] {
            param($a, $b)
            $c = [string]::CompareOrdinal($a.K, $b.K)
            if ($c -ne 0) { $c } else { [string]::CompareOrdinal($a.V, $b.V) }
        })
        $query = ($pairs | ForEach-Object { [uri]::EscapeDataString($_.K) + '=' + [uri]::EscapeDataString($_.V) }) -join '&'
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    $canonical = @($Method, $path, $query,
        "host:$($u.Authority)", "x-sdk-date:$date", '', 'host;x-sdk-date',
        (Get-Hex $sha.ComputeHash($Body))) -join "`n"
    $toSign = "SDK-HMAC-SHA256`n$date`n" + (Get-Hex $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical)))
    $hmac = New-Object Security.Cryptography.HMACSHA256
    $hmac.Key = [Text.Encoding]::UTF8.GetBytes($env:HUAWEICLOUD_SDK_SK)
    $signature = Get-Hex $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($toSign))
    @{
        'X-Sdk-Date'   = $date
        'Authorization' = "SDK-HMAC-SHA256 Access=$env:HUAWEICLOUD_SDK_AK, SignedHeaders=host;x-sdk-date, Signature=$signature"
    }
}

(Invoke-Ws -Path "/vpc/v1/$Project/vpcs").vpcs | Select-Object name, cidr, status
```

The signed call works again:

```text
name     cidr         status
----     ----         ------
larkspur 10.10.0.0/16 OK
```

The same function signs requests to the real Huawei Cloud: there `Uri`
is `https://vpc.$Region.myhuaweicloud.com/v1/...`, and the keys are an
IAM user's.

## 14. Tear it down

In terminal 2, delete everything, the last created first, and wait until
each is gone. Every request is signed now. The first block takes less
than a minute:

```powershell
Invoke-Ws DELETE "/nat/v2/$Project/nat_gateways/$($Nat.id)/snat_rules/$($Snat.id)" | Out-Null
Wait-Until { Test-Gone "/nat/v2/$Project/snat_rules/$($Snat.id)" } 'the SNAT rule to go' | Out-Null
Invoke-Ws DELETE "/nat/v2/$Project/nat_gateways/$($Nat.id)" | Out-Null
Wait-Until { Test-Gone "/nat/v2/$Project/nat_gateways/$($Nat.id)" } 'the NAT gateway to go' | Out-Null

Invoke-Ws DELETE "/elb/v3/$Project/elb/healthmonitors/$($Monitor.id)" | Out-Null
foreach ($m in (Invoke-Ws -Path "/elb/v3/$Project/elb/pools/$($Pool.id)/members").members) {
    Invoke-Ws DELETE "/elb/v3/$Project/elb/pools/$($Pool.id)/members/$($m.id)" | Out-Null
}
Invoke-Ws DELETE "/elb/v3/$Project/elb/pools/$($Pool.id)" | Out-Null
Invoke-Ws DELETE "/elb/v3/$Project/elb/listeners/$($Listener.id)" | Out-Null
Invoke-Ws DELETE "/elb/v3/$Project/elb/loadbalancers/$($Lb.id)" | Out-Null
Wait-Until { Test-Gone "/elb/v3/$Project/elb/loadbalancers/$($Lb.id)" } 'the load balancer to go' | Out-Null

foreach ($e in $LbEip, $NatEip) {
    Invoke-Ws DELETE "/vpc/v1/$Project/publicips/$($e.id)" | Out-Null
    Wait-Until { Test-Gone "/vpc/v1/$Project/publicips/$($e.id)" } "EIP $($e.id) to go" | Out-Null
}

Invoke-Ws POST "/ecs/v1/$Project/cloudservers/delete" @{
    servers = @($Servers | ForEach-Object { @{ id = $_.Id } }); delete_volume = $true
} | Out-Null
foreach ($s in $Servers) { Wait-Until { Test-Gone "/ecs/v1/$Project/cloudservers/$($s.Id)" } "$($s.Name) to go" | Out-Null }
Invoke-Ws DELETE "/kms/v3/$Project/keypairs/larkspur-ops" | Out-Null

Invoke-Ws DELETE "/rds/v3/$Project/instances/$DbId" | Out-Null
Wait-Until { @((Invoke-Ws -Path "/rds/v3/$Project/instances?id=$DbId").instances).Count -eq 0 } 'the database to go' 300 | Out-Null
Invoke-Ws DELETE "/kms/v1/$Project/secrets/larkspur-db-password" | Out-Null
Invoke-Ws POST "/kms/v1.0/$Project/kms/schedule-key-deletion" @{ key_id = $KeyId; pending_days = '7' } | Out-Null

Invoke-Ws DELETE "/smn/v2/$Project/notifications/topics/$TopicUrn" | Out-Null
'Compute, database, secrets and alerts deleted'
```

```text
Compute, database, secrets and alerts deleted
```

Then the cover and the bucket, with step 7's `Invoke-Obs`. It prints
nothing when it works:

```powershell
Invoke-Obs DELETE "/$Bucket/covers/the-hobbit.txt" | Out-Null
Invoke-Obs DELETE "/$Bucket" | Out-Null
Remove-Item $Cover, $Back
```

Last, the firewalls and the network:

```powershell
Invoke-Ws DELETE "/vpc/v3/$Project/vpc/security-groups/$($SgDb.id)" | Out-Null
Invoke-Ws DELETE "/vpc/v3/$Project/vpc/security-groups/$($SgWeb.id)" | Out-Null
foreach ($s in $WebSubnet, $DbSubnet) {
    Invoke-Ws DELETE "/vpc/v1/$Project/vpcs/$($Vpc.id)/subnets/$($s.id)" | Out-Null
    Wait-Until { Test-Gone "/vpc/v1/$Project/subnets/$($s.id)" } "subnet $($s.name) to go" | Out-Null
}
Invoke-Ws DELETE "/vpc/v1/$Project/vpcs/$($Vpc.id)" | Out-Null
"VPCs left: $(@((Invoke-Ws -Path "/vpc/v1/$Project/vpcs").vpcs).Count)"
```

```text
VPCs left: 0
```

The key is only scheduled for deletion, as on Huawei Cloud: KMS keeps
it seven days, in case something still needs it.

Finally, stop WeiStack in terminal 1 with **Ctrl+C**. Then, in terminal 2,
remove what this guide left on the machine: the staging data, the
download, and the keys in terminal 2's environment.

<!-- ci: skip -->
```powershell
Remove-Item "$env:LOCALAPPDATA\larkspur-staging" -Recurse -Force
Remove-Item "$env:TEMP\weistack_0.7.1_windows_amd64.zip*"
Remove-Item Env:\HUAWEICLOUD_SDK_AK, Env:\HUAWEICLOUD_SDK_SK, Env:\HW_ACCESS_KEY, Env:\HW_SECRET_KEY
```

WeiStack itself is still in `weistack` in your home folder, ready for
another guide. If you are done with it, close terminal 1 and delete that
folder, and `%APPDATA%\weistack`, which holds its administrator keys and CA.

This guide talked to WeiStack directly over `http://127.0.0.1`, so it
did not need WeiStack's certificate authority (CA). If you trusted it
earlier to use WeiStack as a proxy, remove it too:

<!-- ci: skip -->
```powershell
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like '*WeiStack local CA*' | Remove-Item
```

## If you close a window

- **Terminal 1:** open PowerShell and run the second block of step 1 again.
  If you had reached step 13, run step 13's first block instead, after
  `cd "$HOME\weistack"`. Your resources are kept.
- **Terminal 2:** the IDs of what you created were in that window, and
  later steps need them. Starting over is quickest. Stop WeiStack with
  **Ctrl+C** in terminal 1, delete the data with
  `Remove-Item "$env:LOCALAPPDATA\larkspur-staging" -Recurse -Force`, and
  go on from the second block of step 1.

Do the same if a step failed halfway and running it again reports that a
name already exists.

## When something goes wrong

| What you see | Why | Fix |
| --- | --- | --- |
| `Unable to connect to the remote server` | WeiStack is not running | look at terminal 1; start it with the second block of step 1 |
| `Only one usage of each socket address` in terminal 1 | another program, or another WeiStack, uses port 8780 | close the other one, then start WeiStack again |
| `The term 'Invoke-Ws' is not recognized` | this window has not run step 2 | see [If you close a window](#if-you-close-a-window) |
| `running scripts is disabled on this system` | a block was saved as a `.ps1` file | paste the block into the window instead |
| `Timed out waiting for ...` | the resource did not become ready | read the last lines in terminal 1, then start over as above |
| nothing happens in terminal 1 | a click in the window selects text and pauses the program | press Esc in terminal 1 |

## PowerShell pitfalls

These cost time in a real run; none is specific to WeiStack.

| Symptom | Cause | Fix |
| --- | --- | --- |
| `weistack.exe : The term 'weistack.exe' is not recognized` | PowerShell does not run programs from the current folder by name | `.\weistack.exe` |
| `"$Path?limit=10"` sends no query | `$Path?` is read as one variable name | `"${Path}?limit=10"` |
| `else` at the prompt: `The term 'else' is not recognized` | at the interactive prompt, a statement ends at the closing `}` of `if` | keep `} else {` on one line |
| A request body has `"System.Collections.Hashtable"` in it | `ConvertTo-Json`'s default depth is 2 | `ConvertTo-Json -Depth 10` |
| Non-ASCII names arrive garbled | PowerShell 5.1 sends a string body as ISO-8859-1 | send UTF-8 bytes, as `Invoke-Ws` does |
| An uploaded file's hash differs from the text | `Set-Content -Encoding UTF8` (5.1) adds a byte-order mark | `[IO.File]::WriteAllText($p, $text, (New-Object Text.UTF8Encoding $false))` |
| A prompt about Internet Explorer, or a parsing error, on `Invoke-WebRequest` | 5.1 parses HTML with Internet Explorer's engine by default | `-UseBasicParsing` |
| An old ID turns up in a new step | variables live as long as the window | open a new window, or `Remove-Variable` |
| `GET .../subnets/` answers 404 `APIGW.0101` | a path built from an empty variable | check the ID before the call |
| A bucket made earlier answers 403 `AccessDenied` after `-iam=enforce` | it was made by an unsigned request, so no account owns it | sign OBS requests from the start, as step 7 does |
| PowerShell 7 only: `The format of value 'SDK-HMAC-SHA256 Access=...' is invalid` | PowerShell 7 checks the `Authorization` header's format, and Huawei's is not the standard one | `-SkipHeaderValidation`, as `Invoke-Ws` adds on PowerShell 7 (5.1 has no such check) |
| Calls work, then fail with 401 after a restart | `-iam=enforce` checks signatures | sign them, as in step 13 |

## See also

- [Getting started](../../docs/getting-started.md), on Windows and elsewhere.
- [The web-app example](../web-app/README.md): a similar stack built with
  Terraform, SDKs and KooCLI, by three IAM users.
- [Coverage](../../docs/coverage.md): every operation WeiStack serves.
