# Example: The road to Egypt

*A Christmas story, told with a cloud. The third of three gifts: myrrh, for
suffering.*

![A desert road at night. Mary rides a donkey and holds the child Jesus, wrapped in cloth, in her arms. He is the light at the centre of the picture. Joseph walks ahead with a staff and leads the donkey. Behind them on the left are the windows of Bethlehem. Ahead on the right are the palms and the pyramids of Egypt beside the Nile, with the first light of morning. The star shines above them.](christmas.svg)

> He arose and took the young child and his mother by night, and departed
> into Egypt.
>
> *from Matthew 2:14*

The wise men had gone home, and the house in Bethlehem was quiet. But the
child Jesus was in danger, and his family had to leave in the night. In this
story you are Joseph. You have one thing to protect, more precious than
anything you own, and you must bring it safely to another country.

Each scene is also a real thing that clouds do:

| Scene | What happens | What you learn |
| --- | --- | --- |
| [1](#1-the-house-in-bethlehem) | What is precious is locked away | a KMS key, and encrypted storage |
| [2](#2-warned-in-a-dream) | You are told to go | regions |
| [3](#3-by-night) | **You carry the child to Egypt** | copying to another region, and checking the copy |
| [4](#4-the-door-is-locked) | You lock the old house | disabling a key |
| [5](#5-the-empty-house) | Herod's men find nothing | what a disabled key does |
| [6](#6-home-to-nazareth) | The family comes home | moving back |

**Time:** about 10 minutes. **Needs:** WeiStack v0.7.1 or later. You need
not know WeiStack, Huawei Cloud or the story. It costs nothing and needs no
cloud account.

The verses are from the [World English Bible](https://worldenglish.bible/),
which is in the public domain.

## Words used here

| Word | Meaning |
| --- | --- |
| region | a place in the world where a cloud has its computers |
| OBS bucket | a place in the cloud that stores files, which are called objects |
| encrypt | to scramble data so that only a key can make it readable |
| KMS | the service that keeps keys; the key itself never leaves it |
| administrator | the one who may do everything |

**About regions in WeiStack.** WeiStack is an emulator: every region is
inside the one program on your machine. As on the real cloud, each region
has a project and keys of its own, and a key from one is unknown in the
other. But nothing travels any distance, and if your machine stops, every
region stops. And where the real OBS sends you on to a bucket's own region,
WeiStack answers for the bucket in any region. Use it to practise the steps and test your programs, not to
keep data safe from a disaster.

## Before you start

You need **Linux** or **macOS**. On Windows, use
[WSL](https://learn.microsoft.com/windows/wsl/install), which gives you a
Linux terminal.

You use **two terminals** on the same machine. Everything goes in
**terminal 1**, unless a step names the other. Paste one block at a time,
and wait until it is done. IDs will differ from the ones shown here.

**Terminal 1.** Install the tools, unless you have them: Python 3.9 or later,
`curl`, `jq` and `git`. On Ubuntu or Debian:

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
cd ~/weistack/examples/the-road-to-egypt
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

## 1. The house in Bethlehem

> They came into the house and saw the young child with Mary, his mother,
> and they fell down and worshiped him. Opening their treasures, they
> offered to him gifts: gold, frankincense, and myrrh.
>
> *Matthew 2:11*

**Terminal 2.** Open it now. Start the cloud, and leave it running:

```bash
cd ~/weistack/examples/the-road-to-egypt
./weistack -iam=enforce -tls-dir state/tls
```

`-iam=enforce` checks who sends each request and what they may do.
Everything lives in memory, and is gone when you stop it.

**Terminal 1.** Load [`road.sh`](road.sh). The dot runs it inside your
shell, so that its commands stay there for you to use:

```bash
. ./road.sh
```

It makes this terminal the administrator's, and says so.

| Command | What it does |
| --- | --- |
| `cloud REGION ...` | sends one signed request to a region ([`road.py`](road.py)) |
| `house NAME REGION` | makes a key, and a bucket that locks everything in it with that key |
| `keep NAME` | puts what it is given into that house |
| `see NAME` | shows what is kept there |
| `key NAME` | prints the ID of the house's key |

Make the house. `ap-southeast-1` is the name of its region:

```bash
house bethlehem ap-southeast-1
```

```text
the house in bethlehem is ready: ap-southeast-1, key 0e9f942b-e45e-4811-97bc-abefea435168
```

In it goes what is most precious, a small record of the child
([`child.json`](child.json)). The first command prints nothing:

```bash
keep bethlehem < child.json
see bethlehem
```

```json
{
  "name": "Jesus",
  "born_in": "Bethlehem",
  "mother": "Mary",
  "gifts": ["gold", "frankincense", "myrrh"]
}
```

You can read it because the key is there, and you may use it. Ask how it is
stored:

```bash
cloud ap-southeast-1 HEAD obs /house-in-bethlehem/child.json
```

```text
x-obs-server-side-encryption: kms
x-obs-server-side-encryption-kms-key-id: ap-southeast-1:c3d2...:key/0e9f942b-e45e-4811-97bc-abefea435168
```

**It worked if** the last line ends with the key of your house.

## 2. Warned in a dream

> An angel of the Lord appeared to Joseph in a dream, saying, "Arise and
> take the young child and his mother, and flee into Egypt, and stay there
> until I tell you, for Herod will seek the young child to destroy him."
>
> *from Matthew 2:13*

King Herod wants no other king. Joseph does not wait for the morning.

Egypt is another region, `af-north-1`: the name Huawei Cloud gives its
region in Cairo. The key of Bethlehem belongs to the region of Bethlehem, so
the new house gets a key of its own:

```bash
house egypt af-north-1
```

```text
the house in egypt is ready: af-north-1, key f383fd3e-9714-4da6-b6bb-7289913a6a39
```

**It worked if** the key is not the one of Bethlehem.

## 3. By night

Now carry him there. The first command opens the record with the key of
Bethlehem, the `|` hands it straight to the second, and OBS locks it with
the key of Egypt. It prints nothing, and leaves no copy on the road:

```bash
see bethlehem | keep egypt
```

Before you leave a place for good, check that everything arrived whole.
`diff` compares the two, and is silent if they are the same:

```bash
diff <(see bethlehem) <(see egypt) && echo "He is safe in Egypt."
```

```text
He is safe in Egypt.
```

**It worked if** you see that line.

## 4. The door is locked

The old house still stands, and the old record is still in it. Disable its
key:

```bash
cloud ap-southeast-1 POST kms '/v1.0/{project}/kms/disable-key' "{\"key_id\": \"$(key bethlehem)\"}"
```

```text
{
  "key_info": {
    "key_id": "0e9f942b-e45e-4811-97bc-abefea435168",
    "key_state": "3"
  }
}
```

**It worked if** `key_state` is `"3"`, which means disabled.

## 5. The empty house

Herod's men come to the house in Bethlehem, and find the old record. Suppose
the worst: that they may read every bucket in the region, as the
administrator may. Try what they would try, from this terminal:

```bash
see bethlehem
```

```text
400 <?xml version="1.0" encoding="UTF-8"?>
<Error><Code>KMS.DisabledException</Code><Message>The specified KMS master key is disabled.</Message>...
```

What is stored there is scrambled, and while its key is disabled, KMS will
not unscramble it for anyone, not even for the administrator. And you, in
Egypt?

```bash
see egypt
```

**It worked if** the first is refused, and the second shows his name. They
came too late. The child is safe.

An honest word about locks: a disabled key can be enabled again by whoever
may manage keys, and an administrator may. To shut a door for good, delete
the old copy, or schedule the key for deletion: KMS waits at least 7 days,
in case it was a mistake, and after that nobody can ever open what it
locked. And if someone ever steals an administrator's keys, replace the keys
at once: they open every house whose key still works, in Egypt too.

## 6. Home to Nazareth

> But when Herod was dead, behold, an angel of the Lord appeared in a dream
> to Joseph in Egypt, saying, "Arise and take the young child and his
> mother, and go into the land of Israel, for those who sought the young
> child's life are dead." He arose and took the young child and his mother,
> and came into the land of Israel. [...] Being warned in a dream, he
> withdrew into the region of Galilee, and came and lived in a city called
> Nazareth.
>
> *from Matthew 2:19-23*

They do not go back to the old house. They make a new one, with a new key,
in the region they came from:

```bash
house nazareth ap-southeast-1
see egypt | keep nazareth
diff <(see egypt) <(see nazareth) && echo "He is home."
see nazareth
```

```text
the house in nazareth is ready: ap-southeast-1, key 5b0c7f0e-6d0a-4c39-9d5e-2f3c1f3a7b11
He is home.
{
  "name": "Jesus",
...
```

**It worked if** he is home.

One of the gifts in that record is myrrh. It was used in burials, a strange
gift for a child. But Jesus grew up in Nazareth, and what he came to do
would cost him his life. Isaiah had written of "a man of suffering"
(*Isaiah 53:3*), and when Jesus had died on the cross, Nicodemus came to
bury him, "bringing a mixture of myrrh and aloes" (*John 19:39*). On the third
day he rose.

He was carried to safety as a child, so that one day he could give his life
for us. That is why this story, too, is good news.

**Merry Christmas.**

## Clean up

Stop WeiStack (terminal 2) with Ctrl+C. Everything you made was in memory,
so it is gone. Then, in terminal 1, remove the program and the
administrator's keys:

```bash
rm -r state weistack
```

## Run it all at once

[`test.sh`](test.sh) plays the whole story and checks every scene. CI runs
it on Linux and macOS. Run it before step 1, or after you have stopped
WeiStack and run `rm -r state`:

```bash
./test.sh
```

It ends with `PASS`.

## When something goes wrong

| Symptom | Cause | Fix |
| --- | --- | --- |
| `no administrator keys`, or `road.py: cannot reach` | WeiStack is not running | start it in terminal 2 (step 1), then `. ./road.sh` again |
| `address already in use` in terminal 2 | another program uses port 8780, perhaps another WeiStack | stop it; or add `-port 8790`, and run `export PORT=8790` before `. ./road.sh` |
| `401`, or `403` | WeiStack was restarted since this terminal loaded `road.sh` | `. ./road.sh` again, and play from step 1 |
| `Duplicate key aliases` | that house is there already | go on with the next command |
| `NoSuchBucket`, or `NoSuchKey` | a house was not made, or nothing was put in it | run the step that does it |
| `KMS.DisabledException` before step 5 | the key was disabled already | stop WeiStack, start it again, then `. ./road.sh` and play from step 1 |

## What to try next

- **Open the old house again.** Send the request of step 4 with
  `enable-key` in place of `disable-key`, then `see bethlehem`.
- **Read what else KMS and OBS do:** [KMS](../../docs/services/kms.md),
  [OBS encryption](../../docs/services/obs.md#server-side-encryption).

## Three gifts, three stories, one person

- Gold, for a king: [No room at the inn](../no-room-at-the-inn/README.md)
- Frankincense, for worship:
  [Keeping watch by night](../keeping-watch-by-night/README.md)
- Myrrh, for suffering: *The road to Egypt* (this one)
