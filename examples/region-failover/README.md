# Example: the night Johannesburg went dark

A small company sells concert tickets. Its shop runs in Johannesburg, and
a small copy of it waits in Singapore. On the busiest night of the year,
the whole Johannesburg region stops answering.

You are the operator. In this guide you build the shop in both regions,
break one of them, move the customers to the other, and move them back.
You measure the two numbers that matter: **how long the shop was down**,
and **how many orders were lost**. At the end, the audit log shows who did
what.

It runs on your computer, on WeiStack, which emulates Huawei Cloud's APIs.
It costs nothing and needs no cloud account.

**Time:** about 40 minutes, most of it reading and waiting. **Needs:**
WeiStack v0.8.0 or later: earlier releases cannot make a whole region
fail. You need not know WeiStack, Huawei Cloud or Terraform.

**The failover is not automatic.** WeiStack has no DNS failover yet, so
here a person moves the customers to the other region, with the commands of
step 6.

## Words used here

| Word | Meaning |
| --- | --- |
| region | a place where the cloud has data centres: `af-south-1` is Johannesburg, `ap-southeast-3` is Singapore |
| endpoint | the address of one service in one region, such as `vpc.af-south-1.myhuaweicloud.com` |
| standby | a small copy that waits until it is needed |
| failover, fail back | moving the customers to the standby, and home again |
| recovery time | how long customers could not buy (the goal for it is called the RTO) |
| lost orders | orders a customer was told are saved, and that are gone after the failover (the goal for this is the RPO) |
| VPC, subnet | a private network in the cloud, and a part of it |
| server (ECS), load balancer (ELB) | a virtual machine, and what shares the customers between several of them |
| public IP (EIP) | an address that can be reached from the internet |
| RDS | a database the cloud runs for you |
| OBS bucket | a named place in the cloud that stores files |
| KMS key | a key the cloud keeps, and encrypts your data with |
| CSMS secret | a password the cloud keeps, encrypted |
| IAM | decides who may do what |
| Terraform, module | a tool that builds what `.tf` files describe; a module is a description you can use more than once |
| audit log | the record of every request: who, what, when, and the answer |
| CA | a certificate authority: your tools trust the certificates it signs |

## What you build

![Inside Huawei Cloud there are two regions, built from the same Terraform module. Each has a public IP (EIP), a VPC, a KMS key and a CSMS secret with the database password. In the VPC, the web subnet has a load balancer (ELB, port 80) in front of the web servers, and the db subnet has an encrypted RDS MySQL database. Johannesburg, af-south-1, has the VPC 10.10.0.0/16 and 3 servers: customers go there every day. Singapore, ap-southeast-3, has the VPC 10.20.0.0/16 and 1 server, then 3: customers go there after the failover. Outside the regions, the global services: an OBS bucket in af-south-1 with the orders, copied every 20 seconds to an OBS bucket in ap-southeast-3 with the backups and, after the failover, the orders; and IAM, with the operator and the shop as users in both regions.](../../docs/diagrams/region-failover.svg)

| File | What it is |
| --- | --- |
| [`shop/`](shop/main.tf) | the module: the whole shop, in one region |
| [`johannesburg/`](johannesburg/main.tf), [`singapore/`](singapore/main.tf) | use the module, with 3 servers and with 1 |
| [`people/`](people/main.tf) | the two users: `shop-operator` (you) and `shop-app` (the shop) |
| [`shop.py`](shop.py) | the shop's program: sells, backs up, restores, reports |
| [`env.sh`](env.sh) | sets up a terminal |
| [`who.jq`](who.jq) | turns the audit log into a short list |

What belongs to one region, and what does not:

| | Services here | When Johannesburg is down |
| --- | --- | --- |
| In one region | VPC, ECS, ELB, EIP, RDS, KMS, CSMS | Johannesburg's do not answer; Singapore's do |
| Global | IAM | still answers: you can still sign your requests |
| Global, but each bucket is in one region | OBS | Johannesburg's bucket does not answer; Singapore's does |

This is why Singapore has a key, a secret and a bucket of its own. A
backup that only Johannesburg's key can open is of no use tonight.

### What is real here, and what is not

- **A region in WeiStack is a name, not a place.** Both regions are in one
  program on your computer. Each has its own networks, servers, databases
  and keys, and can be made to fail alone. But there is no distance
  between them, so nothing here tells you how long a copy between two real
  regions takes.
- **Servers, load balancers and databases are records.** WeiStack creates,
  lists and changes them as Huawei Cloud would, but no computer boots, no
  traffic passes the load balancer, and no MySQL runs. So `shop.py` plays
  the web servers, and saves each order as a small file in the region's
  bucket instead of a row in the database. The files are real, and so are
  their encryption and their loss.
- **The region fails for requests only.** What was in it is still there
  when it comes back. After a real disaster, it may not be.
- **WeiStack answers for a bucket on any region's endpoint**
  ([issue #363](https://github.com/victor-akande/weistack/issues/363)). So
  Johannesburg's bucket could still be read through Singapore's endpoint,
  which would be a false rescue. `shop.py` never does that: it reaches
  each bucket through its own region's endpoint only.

## Before you start

You need **Linux** or **macOS**. On Windows, install Ubuntu with
[WSL](https://learn.microsoft.com/windows/wsl/install) and do everything
in it. Install:

- [Terraform](https://developer.hashicorp.com/terraform/install) 1.6 or later
- [Python](https://www.python.org/downloads/) 3.9 or later
- [jq](https://jqlang.org/download/), which reads JSON
- [Git](https://git-scm.com/downloads) and `curl`

You use **three terminals**:

| Terminal | For |
| --- | --- |
| 1 | you, the operator: every command, unless a step says otherwise |
| 2 | WeiStack |
| 3 | the shop |

Paste one block at a time, and wait until it is done. Times, IDs and counts
will differ from the ones shown.

**Terminal 1.** Check the tools, then get this example:

```bash
terraform version && python3 --version && jq --version
git clone https://github.com/victor-akande/weistack.git ~/weistack
cd ~/weistack/examples/region-failover
mkdir state
```

**It worked if** you see three versions, and `ls` shows `shop.py` and
`state`. `state/` will hold everything the guide writes, keys included.

## 1. Download WeiStack and Terraform's plugins

**Terminal 1.** Download WeiStack, and check that the file is the one that
was released. On Linux:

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

```text
weistack_0.8.0_linux_amd64.tar.gz: OK
```

Stop here if it does not say `OK`. Then let Terraform download its Huawei
Cloud plugin, once for the three folders. It is large, so this can take a
few minutes:

```bash
export TF_PLUGIN_CACHE_DIR="$PWD/state/plugins"
mkdir -p "$TF_PLUGIN_CACHE_DIR"
for folder in people johannesburg singapore; do terraform -chdir=$folder init; done
```

**It worked if** you see `Terraform has been successfully initialized!`
three times.

## 2. Start WeiStack

**Terminal 2.** Open it now. Start WeiStack and leave it running:

```bash
cd ~/weistack/examples/region-failover
./weistack -persist -data-dir state/data -tls-dir state/tls -iam=enforce
```

`-iam=enforce` checks who sends each request and what they may do.
`-persist` keeps everything in `state/`, so you can stop WeiStack with
Ctrl+C and start it again with the same command.

**Terminal 1.** Fetch WeiStack's CA, so that your tools trust it:

```bash
curl -fsS -o state/ca.pem http://127.0.0.1:8780/_weistack/ca
head -n 1 state/ca.pem
```

```text
-----BEGIN CERTIFICATE-----
```

**It worked if** terminal 2 says that WeiStack is `ready`, and you see that
line.

## 3. Create the operator and the shop's user

**Terminal 1.** Act as the administrator for a moment, and create the two
users. The dot at the start makes `env.sh` change this terminal's
settings. From then on, what you run in it calls WeiStack on your own
machine, although the addresses are Huawei Cloud's
(`….myhuaweicloud.com`):

```bash
. ./env.sh admin
terraform -chdir=people apply
```

Terraform lists what it will create, and asks. Type `yes`, here and every
time it asks:

```text
Apply complete! Resources: 23 added, 0 changed, 0 destroyed.
```

From now on you are the operator:

```bash
. ./env.sh operator
```

```text
acting as operator
```

**It worked if** you see that line. The shop's user, `shop-app`, may read
and write files. It can delete nothing, and change nothing in the stack.

**If you close terminal 1**, open a new one and run these two lines:

```bash
cd ~/weistack/examples/region-failover
. ./env.sh operator
```

## 4. Build the shop twice

**Terminal 1.** Build it in Johannesburg. This takes about a minute, and
the database is what you wait for. Then build it in Singapore:

```bash
terraform -chdir=johannesburg apply
```

```bash
terraform -chdir=singapore apply
```

Each ends with a list. This is Singapore's:

```text
Apply complete! Resources: 19 added, 0 changed, 0 destroyed.

Outputs:

kms_key_id = "f3c102b1-79f7-487d-8b8f-76845d67de7b"
web_servers = [
  "ticketshop-web-1",
]
```

Each region has its own folder, and its own Terraform state. That matters:
one state for both would make every Terraform command ask Johannesburg
first, and tonight Johannesburg will not answer.

Terminal 2 shows lines with `404` or `501` meanwhile, about 30 in all.
Terraform asks for details that WeiStack does not emulate, and goes on
without them.

**It worked if** Johannesburg lists three web servers and Singapore one,
and their `kms_key_id` differ.

## 5. Open the shop

**Terminal 3.** Open it now. First say which region the customers go to.
The file `state/live-region` plays the part of DNS. Then open the shop,
and leave it running:

```bash
cd ~/weistack/examples/region-failover
. ./env.sh app
echo af-south-1 > state/live-region
./shop.py open
```

```text
acting as app
16:20:13  order 1 saved in af-south-1
16:20:14  order 2 saved in af-south-1
...
16:20:33  backup  20 orders copied to ap-southeast-3, encrypted with key ap-southeast-3:0e24...a758:key/f3c102b1-79f7-487d-8b8f-76845d67de7b
```

All times in this example are in UTC, so they may differ from your clock.

One customer buys every second. Every 20 seconds, the backup job reads
the orders in Johannesburg and writes them to one file in Singapore.
Singapore's bucket encrypts it with Singapore's key: compare the end of
that line with the `kms_key_id` of step 4.

**It worked if** the backup line names `ap-southeast-3` and Singapore's
key. Wait for two backups before you go on.

## 6. Johannesburg goes dark

### Break it

**Terminal 1.** Tell WeiStack to answer every request to `af-south-1` with
an error, until you say otherwise. `ws` is WeiStack's own command, which
`env.sh` set up; it acts as WeiStack's administrator:

```bash
ws admin POST faults '{"type": "request", "region": "af-south-1", "status": 503, "times": 0}'
```

It answers with the rule it added, as JSON. Terminal 3 now shows customers
being turned away, and soon a backup that
fails:

```text
16:21:08  order 55 saved in af-south-1
16:21:09  order 56 REFUSED: af-south-1 answered 503 SlowDown
...
16:21:14  backup  FAILED: af-south-1 answered 503 SlowDown
```

**The clock is running.** Read on, but do not stop for long: the time you
take is the time your customers wait.

### Find out what is down

Ask three services who answers. These requests carry no signature, so a
service that is up refuses them with `401`:

```bash
for name in vpc.af-south-1 vpc.ap-southeast-3 iam; do
  curl -s --cacert state/ca.pem -o /dev/null -w "$name %{http_code}\n" https://$name.myhuaweicloud.com/v3/projects
done
```

```text
vpc.af-south-1 503
vpc.ap-southeast-3 401
iam 401
```

Johannesburg is down. Singapore is up, and so is IAM, which is global. So
you decide to fail over.

### Fail over

**First, make Singapore big enough** for all the customers. Type `yes`:

```bash
terraform -chdir=singapore apply -var web_servers=3
```

```text
Apply complete! Resources: 4 added, 0 changed, 0 destroyed.
```

**Second, restore the orders** from the newest backup, which is in
Singapore:

```bash
./shop.py restore
```

```text
newest backup: backups/20261224T162054Z.json, 40 orders
written to ap-southeast-3: 40 orders
```

**Third, send the customers there:**

```bash
echo ap-southeast-3 > state/live-region
```

**It worked if** terminal 3 says `saved in ap-southeast-3` again. The shop
is open.

## 7. Count the damage

**Terminal 1.** Ask for the report:

```bash
./shop.py report
```

```text
orders refused                  18
first order refused             16:21:09
first order saved again         16:21:28, in ap-southeast-3
recovery time                   18 seconds
orders confirmed                61
of these, in ap-southeast-3     46
orders lost                     15 (numbers 41 to 55)
```

These are measurements of your own run, not of Huawei Cloud. `shop.py`
keeps a receipt of what each customer was told, outside the cloud
(`state/receipts.jsonl`), and compares the receipts with the orders that
Singapore has.

- **Recovery time** is from the first customer refused to the first one
  served again. Most of it was you, reading and typing.
- **Lost orders** are the ones taken after the last backup. Those
  customers were told `saved`. With a backup every 20 seconds, you lose up
  to about 20 seconds of orders; the number depends on the moment
  Johannesburg failed.

So a shorter recovery time needs a quicker operator or more servers
waiting, and fewer lost orders need more frequent backups.

**It worked if** `orders lost` is about the number of orders between the
last good `backup` line and the first `REFUSED` in terminal 3.

## 8. Who did what

**Terminal 1.** The [audit log](../../docs/audit.md) has every request,
with who signed it. List the changes since the outage began:

```bash
ws audit tail -n 100000 -output json | jq -nrf who.jq
```

```text
16:21:08  admin          AddFault       WeiStack        allowed  1x
16:21:09  shop-app       PUT            af-south-1      refused  18x
16:21:16  shop-operator  CreateServers  ap-southeast-3  allowed  2x
16:21:27  shop-operator  CreateMember   ap-southeast-3  allowed  2x
16:21:27  shop-operator  PutObject      ap-southeast-3  allowed  40x
16:21:28  shop-app       PutObject      ap-southeast-3  allowed  7x
```

Read it as the story of the night. The administrator broke the region.
The shop's orders were refused. The operator added two servers, put them
behind the load balancer (`CreateMember`), and restored the orders. Then
the shop's orders were saved again, in Singapore.

One thing is missing: the change of `state/live-region`. It is a file on
your computer, not a request to the cloud.

**It worked if** you see `AddFault` by `admin` and `CreateServers` by
`shop-operator`.

## 9. Fail back

Johannesburg is repaired. **Terminal 1.** Remove the fault, and check that
what you built there is still as you described it:

```bash
ws admin DELETE faults
terraform -chdir=johannesburg plan
```

```text
No changes. Your infrastructure matches the configuration.
```

Customers are still in Singapore, and Johannesburg does not have their
orders yet. Moving back is planned, so close the shop for a minute rather
than lose orders again.

**Terminal 3.** Press Ctrl+C. It says `the shop is closed`.

**Terminal 1.** Copy the orders that Johannesburg does not have, and send
the customers home:

```bash
./shop.py return
echo af-south-1 > state/live-region
```

```text
ap-southeast-3 has 51 orders
new for af-south-1, and copied: 11 orders
```

**Terminal 3.** Open the shop again:

```bash
./shop.py open
```

**Terminal 1.** Make Singapore small again. Without `-var`, it goes back
to one server. Type `yes`:

```bash
terraform -chdir=singapore apply
```

```text
Apply complete! Resources: 0 added, 0 changed, 4 destroyed.
```

And ask for the report again:

```bash
./shop.py report
```

```text
...
of these, in af-south-1         92
orders lost                     0
```

The lost orders are back, because Johannesburg came back with its data.
Do not count on that after a real outage.

**It worked if** terminal 3 says `saved in af-south-1`, and in the report
`orders lost` is 0.

## 10. Clean up

**Terminal 3.** Press Ctrl+C, and close this terminal.

**Terminal 1.** Destroy both shops, then the users. Type `yes` each time:

```bash
terraform -chdir=johannesburg destroy
```

```bash
terraform -chdir=singapore destroy
```

```bash
. ./env.sh admin
terraform -chdir=people destroy
```

Each ends with `Destroy complete!`, and 23, 19 and 23 resources destroyed.

**Terminal 2.** Stop WeiStack with Ctrl+C, and close this terminal.

**Terminal 1.** Delete what the guide wrote, with every key and password,
and close this terminal too:

```bash
rm -rf state weistack people/.terraform johannesburg/.terraform singapore/.terraform
```

**It worked if** `ls state` finds nothing. `~/weistack` is the copy of the
example; delete it if you do not need it.

## Run it all at once

[`test.sh`](test.sh) does all of the above and checks each step, in a
folder and on a port of its own. It takes about five minutes. CI runs it
on Linux and macOS:

```bash
WEISTACK=./weistack ./test.sh
```

It needs the program that step 1 downloads. If you cleaned up, open
a new terminal, `cd ~/weistack/examples/region-failover`, and do step 1
again first.

## When something goes wrong

| What you see | Why | Fix |
| --- | --- | --- |
| `address already in use` in terminal 2 | another program uses port 8780, perhaps another WeiStack | add `-port 8790` to its command, use 8790 in step 2's `curl`, and run `export PORT=8790` in terminals 1 and 3 before `. ./env.sh` |
| `weistack.db: timeout` in terminal 2 | a WeiStack that you started in this folder still runs | stop it with Ctrl+C in its terminal, then start WeiStack again |
| `the body must be a JSON fault rule` in step 6 | WeiStack is older than v0.8.0, or part of the command is missing | `./weistack version`; do step 1 again |
| `env.sh: no state/operator.csv` | step 3 did not finish, or you are in another folder | `cd ~/weistack/examples/region-failover`; do step 3 |
| `ws: command not found`, or `shop.py: HW_ACCESS_KEY is not set` | a new terminal | `. ./env.sh operator` (terminal 3: `. ./env.sh app`) |
| `Apply cancelled.` | Terraform got something other than `yes` | run the command again and type `yes` |
| `certificate verify failed`, or `certificate signed by unknown authority` | `state/ca.pem` is from another WeiStack | do the `curl` of step 2 again |
| Terraform says `The service is currently unable to handle the request` | you ran it for Johannesburg during the outage | that is the outage; work in `singapore`, or remove the fault first |
| `shop.py: there is no backup in ap-southeast-3` | Johannesburg failed before the first backup | `ws admin DELETE faults`, wait for a `backup` line, and start step 6 again |
| `orders lost` is 0 in step 7 | Johannesburg failed right after a backup | nothing is wrong: you were lucky |
| `Incorrect IAM authentication information` | the keys are from another WeiStack, or your clock is more than 15 minutes off | `. ./env.sh operator` again; check `date` |

## What to try next

- **Beat your time.** Do steps 6 to 9 again. Now you know the commands:
  how much shorter is the recovery time?
- **Lose fewer orders.** Change `BACKUP_EVERY` in `shop.py` to 5, open the
  shop again, and repeat steps 6 and 7.
- **Keep three servers in Singapore all the time.** The failover then
  needs no Terraform. On Huawei Cloud you would pay for them every day.
- **Break only one service.** Add `"service": "obs"` to the fault of step
  6, and see what still answers: [Injecting faults](../../docs/faults.md).
- **Give each person less.** [A production-style web app](../web-app/README.md)
  has a deployer who builds and an operator who can only look.
