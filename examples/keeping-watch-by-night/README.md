# Example: Keeping watch by night

*A Christmas story, told with a cloud. The second of three gifts:
frankincense, for worship.*

![A hillside outside Bethlehem at night. Shepherds sit and stand around a small fire among their sheep, and one of them comes home with a lost lamb on his shoulders. Above them a great angel shines, with more angels behind. In the distance, at the centre of the picture, a star shines down on the stable in Bethlehem where the newborn Jesus lies.](christmas.svg)

> There were shepherds in the same country staying in the field, and
> keeping watch by night over their flock.
>
> *Luke 2:8*

On the night that Jesus was born, the first to hear of it were at work.
They were shepherds, and it was their turn to stay awake. In this story you
are one of them. You keep a small flock, one sheep goes missing, and before
the night is over you are kneeling beside a manger.

Many people still work at night so that others can sleep, and some of them
watch over computers. Each scene is also a real thing that clouds do:

| Scene | What happens | What you learn |
| --- | --- | --- |
| [1](#1-the-fold) | You build the fold | a private network |
| [2](#2-the-flock) | Three sheep, and a shepherd | servers behind a load balancer |
| [3](#3-counting-the-flock) | You count them | health: `ONLINE` |
| [4](#4-one-is-missing) | One is missing | health: `OFFLINE` |
| [5](#5-until-he-found-it) | You search until you find it | a fault you cause on purpose, and trying again |
| [6](#6-good-news-of-great-joy) | **You find the child, and tell everyone** | storage: a bucket and an object |

**Time:** about 10 minutes. **Needs:** WeiStack v0.7.1 or later. You need
not know WeiStack, Huawei Cloud or the story. It costs nothing and needs no
cloud account.

The verses are from the [World English Bible](https://worldenglish.bible/),
which is in the public domain.

## Words used here

| Word | Meaning |
| --- | --- |
| VPC, subnet | a private network in the cloud, and a part of it |
| ECS server | a computer in the cloud; WeiStack keeps its record and its state, but no real computer runs |
| load balancer (ELB) | shares the work between several servers |
| pool, member | the group of servers a load balancer uses, and one server in it |
| health monitor | checks every member, so that work goes only to those that can do it |
| fault injection | causing a failure on purpose, to see what happens |
| OBS bucket | a place in the cloud that stores files, which are called objects |

## Before you start

You need **Linux** or **macOS**. On Windows, use
[WSL](https://learn.microsoft.com/windows/wsl/install), which gives you a
Linux terminal.

You use **two terminals** on the same machine. Everything goes in
**terminal 1**, unless a step names the other. Paste one block at a time,
and wait until it is done. IDs will differ from the ones shown here.

**Terminal 1.** Install the tools, unless you have them: `curl`, `jq` and
`git`. On Ubuntu or Debian:

```bash
sudo apt-get update
sudo apt-get install -y curl jq git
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
cd ~/weistack/examples/keeping-watch-by-night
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

## 1. The fold

A fold is the walled place where sheep are safe at night.

**Terminal 2.** Open it now. Start the cloud, and leave it running.
Everything you make lives in memory, and is gone when you stop it.
`-tls-dir state/tls` keeps WeiStack's own keys in this directory:

```bash
cd ~/weistack/examples/keeping-watch-by-night
./weistack -tls-dir state/tls
```

**Terminal 1.** Load [`flock.sh`](flock.sh). The dot runs it inside your
shell, so that its commands stay there for you to use:

```bash
. ./flock.sh
```

| Command | What it does |
| --- | --- |
| `cloud ...` | sends one request to the cloud |
| `fold` | makes the network, with one subnet |
| `sheep NAME NUMBER` | brings in a sheep: a server, with that address |
| `shepherd NAME...` | makes a load balancer that watches those sheep |
| `flock` | counts the flock |
| `stray NAME` | the sheep wanders off: its server stops |
| `search NAME` | looks for it once: starts its server |

Each is a few lines in `flock.sh`, where you can read the requests it sends.
Now build the fold:

```bash
fold
```

```text
the-fold is ready: 10.25.8.0/24
```

**It worked if** you see that line. **If you close terminal 1**, open a new
one, go to the directory of the example, and run `. ./flock.sh`.

## 2. The flock

Bring in three sheep, and set a shepherd over them:

```bash
sheep olive 11
sheep lily 12
sheep dove 13
shepherd olive lily dove
```

```text
olive comes in: 10.25.8.11
lily comes in: 10.25.8.12
dove comes in: 10.25.8.13
the shepherd watches olive
the shepherd watches lily
the shepherd watches dove
```

Each sheep is a server. The shepherd is a load balancer with a pool, the
three servers as its members, and a health monitor.

**It worked if** the shepherd watches all three.

## 3. Counting the flock

A shepherd counts, and then counts again:

```bash
flock
```

```text
olive	10.25.8.11	ONLINE
lily	10.25.8.12	ONLINE
dove	10.25.8.13	ONLINE
3 of 3 are here
```

A new server takes about two seconds to start. If one is still `OFFLINE`,
count again.

**It worked if** it says `3 of 3 are here`.

## 4. One is missing

The night is long, and Lily is small. She wanders off:

```bash
stray lily
```

Wait three seconds, and count:

```bash
flock
```

```text
olive	10.25.8.11	ONLINE
lily	10.25.8.12	OFFLINE
dove	10.25.8.13	ONLINE
2 of 3 are here
```

Nobody told the shepherd. Her server stopped, and her health followed. On a
real cloud the load balancer would now send its work to the other two, and
the people who use the service might never notice. The one who keeps watch
does.

**It worked if** `lily` is `OFFLINE`.

## 5. Until he found it

It is dark on the hills, and a search does not always succeed the first
time. Make the next three searches fail. This is a *fault*, a failure you
ask for:

```bash
cloud POST _weistack /faults '{"type": "request", "service": "ecs", "method": "POST", "path": "/v1/*/cloudservers/action", "status": 429, "times": 3}'
```

It answers with the fault, and `"remaining": 3`. Now look for her:

```bash
search lily
```

```text
429 {"request_id":"...","error_code":"APIGW.0308","error_msg":"The throttling threshold has been reached."}
```

That is what Huawei Cloud says when it gets too many requests at once. It
does not mean *never*. It means *not now, try again*. So do not give up:

```bash
until search lily; do sleep 1; done
```

```text
429 {"request_id":"...","error_code":"APIGW.0308","error_msg":"The throttling threshold has been reached."}
429 {"request_id":"...","error_code":"APIGW.0308","error_msg":"The throttling threshold has been reached."}
lily is found, and on the way home
```

Wait three seconds, and count:

```bash
flock
```

**It worked if** it says `3 of 3 are here`.

Good programs try again like this, and wait a little in between. You have
just tested one, without waiting for a bad night.

When the child who was born that night had grown up, he told a story about
a shepherd like you:

> "Which of you men, if you had one hundred sheep, and lost one of them,
> wouldn't leave the ninety-nine in the wilderness, and go after the one
> that was lost, until he found it? When he has found it, he carries it on
> his shoulders, rejoicing."
>
> *Luke 15:4-5*

He was telling them what God is like. And he said of himself, "I am the
good shepherd" (*John 10:11*).

## 6. Good news of great joy

The flock is safe, and the fire is low. Then the sky fills with light:

> The angel said to them, "Don't be afraid, for behold, I bring you good
> news of great joy which will be to all the people. For there is born to
> you today, in David's city, a Savior, who is Christ the Lord. This is the
> sign to you: you will find a baby wrapped in strips of cloth, lying in a
> feeding trough."
>
> *Luke 2:10-12*

While you were out on the hills, **Jesus was born** in Bethlehem. There was
no room at the inn, so Mary laid him in a manger, the trough that animals
eat from. The manger is a storage bucket, as in
[the first story](../no-room-at-the-inn/README.md), and it holds the record
of his birth. These two print nothing:

```bash
cloud PUT obs /bethlehem-manger
cloud PUT obs /bethlehem-manger/birth.json @../no-room-at-the-inn/birth.json
```

> The shepherds said to one another, "Let's go to Bethlehem, now, and see
> this thing that has happened, which the Lord has made known to us." They
> came with haste, and found both Mary and Joseph, and the baby was lying
> in the feeding trough.
>
> *from Luke 2:15-16*

Go with them, and see:

```bash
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

It is all just as the angel said. They could not keep it to themselves, and
told everyone. Leave the news where others will find it, and read it back:

```bash
cloud PUT obs /good-news
cloud PUT obs /good-news/from-the-shepherds 'We have seen him. A Savior is born, who is Christ the Lord.'
cloud GET obs /good-news/from-the-shepherds
```

```text
We have seen him. A Savior is born, who is Christ the Lord.
```

**It worked if** you see his name, and then the news.

> The shepherds returned, glorifying and praising God for all the things
> that they had heard and seen, just as it was told them.
>
> *Luke 2:20*

Later, wise men brought the child gold, frankincense and myrrh.
Frankincense was burned in the temple, in worship. The shepherds had none
to give, so they gave the worship itself.

**Merry Christmas.**

## Clean up

Stop WeiStack (terminal 2) with Ctrl+C. Everything you made was in memory,
so it is gone. Then, in terminal 1, remove the program and its keys:

```bash
rm -r state weistack
```

## Run it all at once

[`test.sh`](test.sh) plays the whole story and checks every scene. CI runs
it on Linux and macOS. It also needs Python 3. Run it before step 1, or
after you have stopped WeiStack and run `rm -r state`:

```bash
./test.sh
```

It ends with `PASS`.

## When something goes wrong

| Symptom | Cause | Fix |
| --- | --- | --- |
| `curl: (7) Failed to connect` | WeiStack is not running | start it in terminal 2 (step 1), then `. ./flock.sh` again |
| `address already in use` in terminal 2 | another program uses port 8780, perhaps another WeiStack | stop it; or start with `./weistack -tls-dir state/tls -port 8790`, and run `export PORT=8790` before `. ./flock.sh` |
| `command not found: flock`, or `flock` prints its own help | this terminal has not loaded `flock.sh`; Linux has another command of that name | `. ./flock.sh` |
| `flock` counts more or fewer than three | a step ran twice, or not at all | stop WeiStack, start it again, and play from `. ./flock.sh` in step 1 |
| `Ecs.0100` | the server is not in the right state: a sheep strays only when it is here, and is found only when it is lost | run `flock`, wait three seconds, and go on from what it shows |

## What to try next

- **A deeper trouble.** Send the fault
  `{"type": "lifecycle", "transition": "ecs.server.start"}`, then `stray`
  and `search` again: the cloud accepts the search, but the start fails and
  leaves the server in `ERROR`. [Injecting faults](../../docs/faults.md)
  lists everything that can fail.
- **See how health is decided:** [ELB](../../docs/services/elb.md).

## Three gifts, three stories, one person

- Gold, for a king: [No room at the inn](../no-room-at-the-inn/README.md)
- Frankincense, for worship: *Keeping watch by night* (this one)
- Myrrh, for suffering: [The road to Egypt](../the-road-to-egypt/README.md)
