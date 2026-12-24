# Example: No room at the inn

*A Christmas story, told with a cloud.*

![A clear night over Bethlehem. A great star shines down on an open stable. In a manger, in the warm light at the centre of the picture, lies the newborn Jesus, with Mary kneeling and Joseph standing beside him. Three wise men ride towards him on camels from the left, carrying gifts. On the right an angel shines above the shepherds and their sheep. Behind them are the lit windows of the town, where there was no room at the inn.](christmas.svg)

> She gave birth to her firstborn son. She wrapped him in bands of cloth,
> and laid him in a feeding trough, because there was no room for them in
> the inn.
>
> *Luke 2:7*

Two thousand years ago a child was born in a town so full that his first
bed was a manger, the trough that animals eat from. This guide tells the
story of that night, and you play it on a cloud that runs on your own
machine. Each scene is also a real thing that clouds do:

| Scene | What happens | What you learn |
| --- | --- | --- |
| [1](#1-bethlehem) | You found a little town | a private network (VPC) |
| [2](#2-the-census) | Everyone comes home to be counted | subnets, and the inventory |
| [3](#3-no-room-at-the-inn) | The inn is full | a quota, and the error it gives |
| [4](#4-laid-in-a-manger) | **Jesus is born** | storage: a bucket and an object |
| [5](#5-the-shepherds-hear-the-good-news) | An angel tells the shepherds | a topic that sends messages |
| [6](#6-wise-men-from-the-east) | Three visitors bring him gifts | passes that expire, and policies |
| [7](#7-herod-is-refused) | A jealous king looks for him, in vain | a Deny, and the audit log |
| [8](#8-the-light-shines) | The light shines | |

**Time:** about 15 minutes. **Needs:** WeiStack v0.7.1 or later. You need
not know WeiStack, Huawei Cloud or the story. It costs nothing and needs no
cloud account.

The verses are from the [World English Bible](https://worldenglish.bible/),
which is in the public domain.

## Words used here

| Word | Meaning |
| --- | --- |
| VPC | a private network in the cloud |
| subnet | a part of a VPC, with its own range of addresses |
| quota | the most you may have of something |
| OBS bucket | a place in the cloud that stores files, which are called objects |
| SMN topic | a channel for messages: what is sent to it goes to everyone subscribed |
| policy | a document that says what somebody may do |
| agent | in WeiStack, a visitor with an identity of its own, whose passes expire |
| audit log | the record of every request, allowed or refused |
| JSON | a text format for data that programs read easily |

## What you build

![On your machine, you and four visitors, caspar, melchior, balthasar and herod, send signed requests to WeiStack. Inside the Huawei Cloud it emulates, in the region ap-southeast-1, the VPC bethlehem, 10.25.12.0/24, has three subnets, the rooms of the inn, taken by asher, naomi and reuben. In the region but outside the VPC, the SMN topic good-news sends its messages to shepherds.py on your machine. Outside the region, the global service OBS has the bucket bethlehem-manger with the object birth.json, about Jesus, and three gifts: gold, frankincense and myrrh. Herod is refused.](../../docs/diagrams/no-room-at-the-inn.svg)

The bucket is the manger. A manger is a feeding trough, and a bucket is the
humblest place a cloud has to put something down.

## Before you start

You need **Linux** or **macOS**. On Windows, use
[WSL](https://learn.microsoft.com/windows/wsl/install), which gives you a
Linux terminal.

You use **three terminals**, all on the same machine. Everything goes in
**terminal 1**, unless a step names another. Paste one block at a time, and
wait until it is done. IDs and times will differ from the ones shown here.

**Terminal 1.** Install the tools, unless you have them: Python 3.9 or
later, `curl`, `jq` and `git`. On Ubuntu or Debian:

```bash
sudo apt-get update
sudo apt-get install -y python3 curl jq git
```

On macOS, with [Homebrew](https://brew.sh) (skip the first line if it says
the tools are already installed):

```bash
xcode-select --install
brew install jq
```

Get this example and go to its directory. If you have `~/weistack` from
another example, run `git -C ~/weistack pull` in place of the first line:

```bash
git clone https://github.com/victor-akande/weistack.git ~/weistack
cd ~/weistack/examples/no-room-at-the-inn
```

Download WeiStack, and check that the file is the one that was released. On
Linux:

```bash
V=0.7.25
F="weistack_${V}_linux_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/').tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/$F"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep " $F\$" | sha256sum -c -
tar -xzf "$F" weistack
rm "$F"
```

On macOS:

```bash
V=0.7.25
F="weistack_${V}_darwin_$(uname -m | sed 's/x86_64/amd64/').tar.gz"
curl -fsSLO "https://github.com/victor-akande/weistack/releases/download/v$V/$F"
curl -fsSL "https://github.com/victor-akande/weistack/releases/download/v$V/checksums.txt" | grep " $F\$" | shasum -a 256 -c -
tar -xzf "$F" weistack
rm "$F"
```

**It worked if** it says `OK`. Stop here if it does not.

## 1. Bethlehem

> 'You Bethlehem, land of Judah, are in no way least among the princes
> of Judah: for out of you shall come a governor, who shall shepherd my
> people, Israel.'
>
> *from Matthew 2:6*

**Terminal 2.** Open it now. Start the cloud, and leave it running:

```bash
cd ~/weistack/examples/no-room-at-the-inn
./weistack -iam=enforce -quotas vpc.subnet=3 -tls-dir state/tls
```

`-iam=enforce` checks who sends each request and what they may do.
`-quotas vpc.subnet=3` allows three subnets and no more: it is a small inn.
Everything lives in memory, and is gone when you stop it.

**Terminal 1.** Load [`night.sh`](night.sh). The dot runs it inside your
shell, so that its commands stay there for you to use:

```bash
. ./night.sh
```

| Command | What it does |
| --- | --- |
| `cloud ...` | sends one signed request to the cloud ([`night.py`](night.py)) |
| `cloud -as NAME ...` | the same, as one of the visitors |
| `room NAME NUMBER` | takes a room at the inn |
| `ws ...` | `weistack`'s own command, as the administrator |

Now found the town, a small network:

```bash
cloud POST vpc '/v1/{project}/vpcs' '{"vpc": {"name": "bethlehem", "cidr": "10.25.12.0/24"}}'
. ./night.sh
```

```text
{
  "vpc": {
    "id": "4eb3ee36-3849-4023-bfae-24272df5167f",
    "name": "bethlehem",
...
```

The second line loads `night.sh` again, so that it knows the new town.

**It worked if** you see `"name": "bethlehem"`. **If you close terminal 1**,
open a new one, go to the directory of the example, and run `. ./night.sh`.

## 2. The census

> Now in those days, a decree went out from Caesar Augustus that all the
> world should be enrolled. [...] All went to enroll themselves, everyone
> to his own city.
>
> *Luke 2:1, 3*

Caesar wants everyone counted, so families travel to the town they come
from. Bethlehem fills up. The first three to arrive each take a room, which
is a subnet of the town's network:

```bash
room asher 1
room naomi 2
room reuben 3
```

```text
asher has a room: 10.25.12.32/27
naomi has a room: 10.25.12.64/27
reuben has a room: 10.25.12.96/27
```

Now be Caesar, and count them. WeiStack's inventory lists everything in the
account:

```bash
ws admin GET inventory | jq -r '.resources[] | select(.type == "networks") | .name' | sort
```

```text
asher
naomi
reuben
```

**It worked if** you see the three names.

## 3. No room at the inn

> Joseph also went up from Galilee, out of the city of Nazareth, into
> Judea, to David's city, which is called Bethlehem, [...] to enroll
> himself with Mary, who was pledged to be married to him as wife, being
> pregnant.
>
> *Luke 2:4-5*

Two more travellers arrive, late and tired. Mary's child will be born
tonight. They ask for a room:

```bash
room joseph-and-mary 4
```

```text
409 {
  "code": "VPC.9905",
  "message": "Quota exceeded for resources: ['subnet']."
}
```

There is none left. That is the error Huawei Cloud gives when a project has
all the subnets its quota allows. Real accounts have quotas too, and it is
better to meet one here than on the night that matters.

**It worked if** you are turned away.

## 4. Laid in a manger

> While they were there, the day had come for her to give birth.
>
> *Luke 2:6*

There is no room, but there is a place where the animals eat. Make the
manger, a storage bucket. This prints nothing:

```bash
cloud PUT obs /bethlehem-manger
```

And there, that night, **Jesus is born**. Write it down
([`birth.json`](birth.json)), and read it back:

```bash
cloud PUT obs /bethlehem-manger/birth.json @birth.json
cloud GET obs /bethlehem-manger/birth.json
```

```json
{
  "name": "Jesus",
  "born_in": "Bethlehem",
  "mother": "Mary",
  "laid_in": "a manger",
  "because": "there was no room for them in the inn"
}
```

No palace and no trumpets: one small record, in the plainest place in the
cloud. Everything that follows, the angel, the shepherds, the gifts, even
the angry king, is about him.

**It worked if** you see his name.

## 5. The shepherds hear the good news

> There were shepherds in the same country staying in the field, and
> keeping watch by night over their flock.
>
> *Luke 2:8*

The first to hear are not the powerful, but the people on the night shift.

**Terminal 3.** Open it now. [`shepherds.py`](shepherds.py) is a small web
server that waits for messages. Leave it running:

```bash
cd ~/weistack/examples/no-room-at-the-inn
WEISTACK=http://127.0.0.1:8780 python3 shepherds.py
```

```text
The shepherds keep watch by night.
```

**Terminal 1.** Make a topic for the good news, and subscribe the
shepherds to it (`night.sh` keeps its address in `$TOPIC`):

```bash
cloud POST smn '/v2/{project}/notifications/topics' '{"name": "good-news"}'
cloud POST smn "$TOPIC/subscriptions" '{"protocol": "http", "endpoint": "http://127.0.0.1:9000/"}'
```

Wait until terminal 3 says `The shepherds are listening.` A message sent
before that does not reach them. Now send the angel's message
([`messages/angel.json`](messages/angel.json)):

```bash
cloud POST smn "$TOPIC/publish" @messages/angel.json
```

Look at terminal 3:

```text
An angel of the Lord:
  Don't be afraid, for behold, I bring you good news of great joy
  which will be to all the people. For there is born to you today,
  in David's city, a Savior, who is Christ the Lord.
```

Those are the words of *Luke 2:10-11*. One message to a topic reaches
everyone subscribed, whether that is three shepherds or all the people.

**It worked if** the shepherds heard it.

## 6. Wise men from the east

> "Where is he who is born King of the Jews? For we saw his star in the
> east, and have come to worship him."
>
> *Matthew 2:2*

Visitors come from far away. Strangers do not get your keys. Each gets an
identity of his own, whose passes expire after an hour, and a policy that
allows two things: to see the child, and to leave a gift
([`policies/visitor.json`](policies/visitor.json)). The Bible does not say
how many they were, or their names; these are the names tradition gave them:

```bash
for name in caspar melchior balthasar; do
  ws agent create "$name" -policy-file policies/visitor.json
done
```

```text
agent caspar created: policy custom, sessions of up to 1h0m0s
...
```

> They came into the house and saw the young child with Mary, his mother,
> and they fell down and worshiped him. Opening their treasures, they
> offered to him gifts: gold, frankincense, and myrrh.
>
> *Matthew 2:11*

Caspar sees him first, and then each lays down his gift. The gifts print
nothing:

```bash
cloud -as caspar GET obs /bethlehem-manger/birth.json
cloud -as caspar PUT obs /bethlehem-manger/gifts/gold 'Gold, for a king'
cloud -as melchior PUT obs /bethlehem-manger/gifts/frankincense 'Frankincense, for God with us'
cloud -as balthasar PUT obs /bethlehem-manger/gifts/myrrh 'Myrrh, for the one who will die for us'
```

A visitor may leave gifts, but not take any away. If Balthasar tries to
remove the gold:

```bash
cloud -as balthasar DELETE obs /bethlehem-manger/gifts/gold
```

```text
403 <?xml version="1.0" encoding="UTF-8"?>
<Error><Code>AccessDenied</Code><Message>Access Denied</Message>...
```

**It worked if** the first command shows the record of the birth, and the
last one is refused.

## 7. Herod is refused

> Being warned in a dream that they shouldn't return to Herod, they went
> back to their own country another way.
>
> *Matthew 2:12*

King Herod has heard that a king is born, and wants no other king. He asks
the wise men to tell him where the child is. He says he wants to worship
him too. He does not.

Herod is powerful: his policy allows him everything in storage. But it also
has one statement that denies him the manger
([`policies/herod.json`](policies/herod.json)):

```bash
ws agent create herod -policy-file policies/herod.json
cloud -as herod GET obs /
```

He can see that there is a manger: the answer names `bethlehem-manger`. Now
he looks for the child, and then tries to erase him:

```bash
cloud -as herod GET obs /bethlehem-manger/birth.json
cloud -as herod DELETE obs /bethlehem-manger/birth.json
```

```text
403 <?xml version="1.0" encoding="UTF-8"?>
<Error><Code>AccessDenied</Code><Message>Access Denied</Message>...
403 <?xml version="1.0" encoding="UTF-8"?>
<Error><Code>AccessDenied</Code><Message>Access Denied</Message>...
```

A Deny always wins, however much else a king is allowed.

The wise men go home another way. Take back their passes, so that nobody
can use them to find the child:

```bash
for name in caspar melchior balthasar; do
  ws agent revoke "$name" -now
done
```

And who came to the manger that night? The audit log knows (the times are
in UTC):

```bash
cloud who-came
```

```text
18:04:11  caspar     GET    bethlehem-manger/birth.json           allowed by the statement SeeTheChild
18:04:11  caspar     PUT    bethlehem-manger/gifts/gold           allowed by the statement LeaveAGift
18:04:12  melchior   PUT    bethlehem-manger/gifts/frankincense   allowed by the statement LeaveAGift
18:04:12  balthasar  PUT    bethlehem-manger/gifts/myrrh          allowed by the statement LeaveAGift
18:04:20  balthasar  DELETE bethlehem-manger/gifts/gold           denied
18:05:02  herod      GET    bethlehem-manger/birth.json           denied by the statement ButNotTheManger
18:05:02  herod      DELETE bethlehem-manger/birth.json           denied by the statement ButNotTheManger
```

**It worked if** Herod is `denied` twice. The child is safe.

## 8. The light shines

There is one more message to send. Keep an eye on terminal 3:

```bash
cloud POST smn "$TOPIC/publish" @messages/light.json
```

```text
John 1:5:
  The light shines in the darkness, and the darkness hasn't overcome
  it.
```

**Merry Christmas.**

## Clean up

Stop the shepherds (terminal 3) and WeiStack (terminal 2) with Ctrl+C.
Everything you made was in memory, so it is gone. Then, in terminal 1,
remove the files and keys the guide wrote:

```bash
rm -r state weistack
```

## Run it all at once

[`test.sh`](test.sh) plays the whole story and checks every scene. CI runs
it on Linux and macOS. Run it before step 1, or after you have stopped
everything and run `rm -r state`:

```bash
./test.sh
```

It ends with `PASS`.

## When something goes wrong

| Symptom | Cause | Fix |
| --- | --- | --- |
| `connection refused`, `no administrator keys`, or `night.py: cannot reach` | WeiStack is not running | start it in terminal 2 (step 1), then `. ./night.sh` again |
| `address already in use` in terminal 2 | another program uses port 8780, perhaps another WeiStack | stop it; or add `-port 8790`, run `export PORT=8790` before `. ./night.sh` in every new terminal 1, and use 8790 in step 5 |
| `401`, or `403 WeiStack.0403` | WeiStack was restarted since this terminal loaded `night.sh` | `. ./night.sh` again. If only a visitor gets it, make him again, as in the last row |
| `room` says `vpc_id` is invalid | terminal 1 does not know the town | found the town (step 1), then `. ./night.sh` again |
| `room` says the CIDR block `conflicts with the existing subnet` | the room is taken already: you ran step 2 before | go on with step 3 |
| `Address already in use` in terminal 3 | another program uses port 9000 | add `-port 9010` to `shepherds.py`, and use 9010 in the subscription |
| The shepherds hear nothing | they started after the subscription was made, so they missed the confirmation | stop and start again from step 1 |
| `agent ... already exists`, or `agent file ... already exists` | you made him before | go on. If you restarted WeiStack since, run `rm state/agents/NAME.json` and create him again |

## What to try next

- **Make room.** Stop WeiStack, run `rm -r state` in terminal 1, start
  WeiStack with `-quotas vpc.subnet=4`, and play it again from
  `. ./night.sh` in step 1: this time Joseph and Mary find a room. (If you
  have cleaned up, download WeiStack again first.)
  [Quotas](../../docs/quotas.md) lists every limit.
- **Test your own policies** the way Herod tested his:
  [IAM](../../docs/services/iam.md).
- **Let real AI agents in,** with the same kind of passes:
  [AI agents run staging safely, and on the record](../agents-on-the-record/README.md).

## Three gifts, three stories, one person

- Gold, for a king: *No room at the inn* (this one)
- Frankincense, for worship:
  [Keeping watch by night](../keeping-watch-by-night/README.md)
- Myrrh, for suffering: [The road to Egypt](../the-road-to-egypt/README.md)
