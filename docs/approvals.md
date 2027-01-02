# Approvals

Approval rules hold back selected calls until a person approves them.
When IAM policy allows a request and a rule matches it, WeiStack refuses
the call with `403 WeiStack.0901` and keeps the request in memory. A person
inspects the exact request and targets, and approves it. The caller then
sends the exact same request again, and WeiStack lets it through once.

There are two ways to approve, and one server uses one of them:

| | Who can approve | How |
| --- | --- | --- |
| at first | the administrator | the command `weistack approve`, which the refusal spells out |
| once there is a [passkey](#approve-with-a-passkey) | whoever has the passkey, with a fingerprint, a face or a PIN | a page in a browser on the machine where WeiStack runs |

Use a passkey when an AI agent works on the same machine as you: a program
can type `yes`, but it cannot touch the sensor.

Rules require `-iam=enforce`. A server with rules in force refuses to
start under `-iam=accept`.

## What approvals guarantee, and what they do not

### What holds

- **Policy runs first.** A request denied by IAM policy never creates an
  approval. Approval rules can only add a hold; they never grant
  permissions.
- **Exact request binding.** An approval is bound to the caller's
  identity, root access key (or password user), lineage, session
  policies, service, region, method, path, OBS bucket, raw query in the
  order sent, every bound header, the raw request body bytes, and the
  pinned target resources. Changing any of them requires a new approval.
  The session's name is shown but not bound: a retry can come from a new
  session of the same root key and agency, as with Terraform or
  `weistack mcp`. Whoever starts a session chooses its name, so the name
  proves nothing about who calls.
- **Single use and short lifetimes.** A waiting approval expires after
  30 minutes; an approved request works once within 10 minutes; a denied
  request is refused (`WeiStack.0903`) for 10 minutes. Everything lives
  in memory, so stopping or restarting WeiStack ends every waiting and
  approved request.
- **What you read is what you approve.** `weistack approve` sends a hash of
  the details it received with your answer, and the answer counts only for
  exactly those. So does the approval page. If WeiStack has anything else under that ID, it answers
  `409`, decides nothing, and the call still waits. `-deny` sends the hash
  too, but does not show the call. In both cases, run `weistack approve ID`
  without `-deny`, and read what it shows before you answer.
- **Escaped display.** `weistack approve` escapes control characters,
  bidirectional marks, zero-width and other invisible characters, unusual
  spaces, line and paragraph separators, and invalid UTF-8 bytes in values
  from the request, so a caller cannot hide or fake lines before you
  answer. A value too long for your terminal goes on in lines that begin
  with `|>`, and a body stands behind `|`. What you typed before the
  question does not count as an answer.
- **Nothing unseen is approved.** A request whose body cannot be shown is
  refused, except OBS object content uploads (which show size, content
  type, and SHA-256). Values that hold secrets are replaced in what you
  see, and the prompt says so. Such a value or body has a `hash` in place
  of its SHA-256. It is made with a key that is new at every start, so a
  weak password cannot be guessed from it. So has a header with a checksum
  of the body, such as `Content-MD5`. A body sent to OBS keeps its SHA-256
  and such headers, for you to compare an object with: if it is a small JSON
  object with a field such as `password`, whose value is hidden, that value
  can be guessed from them.
- **Tamper-evident rules storage.** Rules live in `<tls-dir>/authority/`,
  outside the data directory and unreachable through any HTTP API. A
  witness file beside the directory records that rules were used; a
  missing or damaged record stops the server from starting until it is
  restored or explicitly reset.
- **Audit trail.** Every request, approval, denial, use, expiration,
  invalidation, rule change, and reset is recorded in the
  [audit log](audit.md). Approvals and uses are flushed to disk before
  they take effect.

### What approvals do not cover

- **Not OS-level separation by itself.** With the
  [system service](service.md) and an agent running as its own OS user
  without `sudo`, the agent cannot read the administrator's keys, edit
  the authority directory, or run `weistack approve`. Without the
  service, or when the agent runs as your own OS user, approvals are
  advisory: any process running as you can read the administrator's keys,
  change the files, or run `weistack approve` (and pipe `yes` into it).
  A passkey stops the last of these, not the first two: see
  [What a passkey does not do](#what-a-passkey-does-not-do).
- **The bootstrap administrator is exempt**, just as it is exempt from
  IAM policy. Any other user or agency, including members of `admin`, is
  subject to rules.
- **Calls with no IAM action cannot be held by any rule:**
  - changing one's own password (`POST /v3/users/{user_id}/password`);
  - unsubscribing through an SMN public unsubscribe link
    (`GET /rest/v2/notifications/subscription/unsubscribe`);
  - updating the CTS configuration (`PUT /v3/{project_id}/configuration`).

  Changing one's own e-mail address or mobile number
  (`PUT /v3.0/OS-USER/users/{user_id}/info`) is held by a rule on
  `iam:users:update`.
- **Settings under a resource are not pinned.** An approval binds the
  resource and the request, not the present value of a setting under it:
  a tag, a topic's attribute, a bucket's configuration, a secret's stage,
  or a policy's version. For example, an approved
  `csms:secret:deleteStage` removes the stage even if it moved to another
  version since approval.
- **Some calls cannot be approved (`WeiStack.0904`).** Reads and lists
  that name no resource, requests whose body or headers exceed 16 KiB,
  bodies that cannot be shown (anything but JSON, or XML for OBS
  configuration and control requests; OBS object content uploads up to
  16 KiB show size, content type, and SHA-256), pre-signed URLs,
  signed-chunk uploads, calls with more than 100 targets, and calls whose
  targets or dependent resources cannot be pinned are refused immediately
  when a rule names them. Only the administrator can make those calls.
  `weistack approvals rules test` names them for your rules, and
  [Service notes](#service-notes) has the actions.
- **The high tier needs a passkey.** Without one, a call that a rule with
  `"tier": "high"` names is refused with `WeiStack.0904`.
- **Accepted asynchronous work is not undone** by changing rules or
  resetting the authority. For scheduled deletions in KMS and CSMS,
  cancel the deletion directly.
- **Owner and mode checks on Windows.** On Windows, WeiStack skips owner
  and permission checks on the authority directory.
- **Standard input need not be a terminal.** `weistack approve` reads a
  line from stdin so scripts and CI tests can pipe `yes` into it. Whoever
  can run the command can also pipe `yes` into it. With a passkey, the
  command approves nothing.

## Approve with a passkey

A passkey is a key that your computer, phone or security key keeps, and uses
only after your fingerprint, your face or its PIN. WeiStack stores the
public half, which is no secret.

### Make the first one

On the machine where WeiStack runs, with rules in force:

```bash
sudo /usr/local/bin/weistack approvals enroll -service -approver "$USER"
```

Without the service, run `weistack approvals enroll`, with the `-tls-dir`
and ports that the server uses. It prints an address and a code:

```text
Open   http://q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn.localhost:8782/enroll
Code   ABCD-EFGH-JKMN-PQRS
```

Open the address in a browser on the same machine, type the code and a name
for the passkey, and use it twice: once to make it, and once to check that
it works. The code works once, for 10 minutes.
Do not give it to anyone, or to an agent.

WeiStack has to run with `-iam=enforce`, because the command makes a code
only when the page has proven that it belongs to this WeiStack: another
program that has the port would get the code. For the same reason, do not
type a code after WeiStack stopped. Start WeiStack, and make a new one.

The address is random, and a new one each time WeiStack starts. A browser may
keep a page that some program showed at an address before, and show it again.
No program can have used an address that did not exist yet. So open the
address that the command has just printed: not an older one from a tab, a
bookmark or the history, and not `localhost:8782`.

**There is no way back.** From then on only a passkey approves, also after
`weistack approvals init -reset`, and WeiStack v0.8 does not start
with this data. That begins with the first `enroll`, also when nobody uses
its code. **v0.7 and older do start, and ignore the rules and the passkey:**
see [Going back to v0.7](#going-back-to-v07). `weistack approve ID -deny` still denies.

Make a second one on another device now, in case you lose the first: run
`enroll` again. The page then also asks for a passkey that approves here
already.

### Approve a call

The refusal of a call names a page, such as
`http://q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn.localhost:8782/a/ap-7k2m9qxw4tzb6c3d`. Open it, read who asks, what
for, and what goes with it, and choose **Approve with passkey** or **Deny**.
Both need the passkey. One use answers one request.

For a call that a rule of the `high` tier names, type the name of what it
acts on first, as the page asks.

### List, revoke, recover

| Command (with the service: under `sudo`, with `-service`) | What it does |
| --- | --- |
| `weistack approvals list` | shows the passkeys, whose they are, where each is kept, whether it is backed up to an account, and when and where it was last used |
| `weistack approvals revoke ID` | removes one. If it was the last, nothing can be approved until you recover |
| `weistack approvals recover -approver USER` | removes **all** passkeys, and prints a code for a new one. For when none is left. The rules stay in force |

Two passkeys cannot have the same name. To tell them apart, WeiStack also
shows what the device and the browser say of themselves:

| Column | What it means |
| --- | --- |
| `KEPT IN` | the password manager or device that keeps it, such as `Google Password Manager` or `Windows Hello`. `not known` when it does not say, or WeiStack does not know the name; `-output json` then has its number, as `model` |
| `BACKED UP` | `yes`: it can be on every device of that account, so it does not say which device approved. `no`: it stays on one device |
| `LAST USED ON` | `the browser's device`, or `another device`, such as a phone that scanned a code, or a security key |

The approval page and the audit log (`passkey_attachment`) say the same of
each approval. These are hints for you, not proof: a changed browser can say
something else. What is proven is which passkey signed, by its `ID`. A
browser gives no serial number or model of a phone.

A passkey becomes `suspended` when its counter says that there may be a
copy of it, and approves no more. Revoke it, and make a new one.

### What a passkey does not do

- **It does not protect WeiStack's own files.** Whoever can write to them
  can remove the rules and every passkey, and start again. Use the
  [service](service.md), and run the agent as an OS user of its own.
- **It does not protect your browser.** A program that runs as you can show
  you another page, or change what you see. That is one more reason for the
  agent's own user. [`weistack doctor -require isolated`](isolation.md#isolated),
  run as the agent's user, checks what it can of both.
- **It does not read for you.** What you approve, happens.
- **A backed-up passkey is as safe as the account it is in,** such as an
  Apple or Google account. WeiStack takes them, and says which they are. A
  security key keeps its passkeys to itself.
- **It does not protect an old address.** While WeiStack is down, another
  program can have the port and show a page at the address of before. What
  you sign there approves nothing, but a code that you type there is known to
  that program. It is worth nothing once WeiStack has started again. On
  Linux, the [service](service.md) keeps the port, also while it is stopped.
  On macOS it does not.
- **It works on that machine only.** The page listens on loopback and
  answers only to its own address under `localhost`, so a browser on another machine can open it only
  through `ssh -L 8782:localhost:8782`, and one outside the container, when WeiStack runs in one, cannot.

**Tested with:** Chromium on Linux, with a virtual passkey, in every build.
By hand: Edge on Windows, with a passkey of the laptop, and with one of a
phone that scanned the code, through `ssh -L 8782:localhost:8782`. Safari,
Touch ID, Firefox and security keys are not tested. The browser has to find names
that end in `.localhost` by itself, as Chromium and Firefox do.

## Rules file

A rules file is a JSON document (at most 256 KiB) with strict validation:
unknown fields, repeated fields (ignoring case), and patterns that match
no action in the catalogue are refused.

```json
{
  "version": 1,
  "rules": [
    {
      "id": "databases",
      "actions": ["rds:instance:deleteInstance", "rds:backup:delete"]
    },
    {
      "id": "prod-buckets",
      "actions": ["obs:bucket:deleteBucket"],
      "resources": ["obs:*:*:bucket:prod-*"]
    }
  ]
}
```

| Field | Required | Rules |
| --- | --- | --- |
| `version` | yes | `1` |
| `rules` | yes | List of up to 200 rules (an empty list `[]` is valid) |
| `rules[].id` | yes | Unique, 1 to 64 characters matching `^[a-z0-9][a-z0-9-]{0,63}$` |
| `rules[].tier` | no | Absent or `"standard"`: any approval. `"high"`: only a [passkey](#approve-with-a-passkey), after typing the name of what the call acts on |
| `rules[].actions` | yes | 1 to 200 action globs, matched without case against action names and classic aliases |
| `rules[].resources` | no | Absent for all resources; otherwise 1 to 200 patterns (`*` or `service:region:account:type:path` with `*` and `?`, no wildcard in the service). Checks that name no resource also match |
| `rules[].principals` | no | Absent for everyone except the bootstrap administrator; otherwise 1 to 200 patterns: `agent:NAME`, `agency:NAME`, or `user:NAME` with globs in `NAME`. Matches the caller and its session lineage |

Leave `principals` out unless you need it. A rule with `principals` holds
the callers it names, and what they start: the sessions and agencies they
go on to use. It does not hold another identity that such a caller makes
or changes with IAM rights of its own, for example a new user. So use
`principals` only for callers whose policy allows no IAM actions, as with
the `readonly` and `operator` policies of [agents](agents.md#rights).

`weistack approvals rules test` and `rules apply` warn about such rules,
because they cannot see what the callers' policies allow. They do not warn
about a rule for `user:*`, which holds everyone, or if you also hold the
IAM actions that make or change identities, for everyone:

```json
{
  "id": "identities",
  "actions": [
    "iam:*:create*", "iam:*:update*", "iam:*:delete*", "iam:*:add*", "iam:*:remove*",
    "iam:*:attach*", "iam:*:detach*", "iam:*:grant*", "iam:*:revoke*", "iam:*:set*"
  ]
}
```

A grant on a KMS key (`kms:cmk:createGrant`) lets another user or account
use the key without IAM rights. A rule with `principals` on the use of a
key does not hold them, so hold `kms:cmk:createGrant` too.

### Starter rules and Terraform notes

`weistack approvals rules starter` prints a starting rules file (15
destructive and trust-changing actions) to stdout and a note to stderr.
It is not applied by default.

Two Terraform behaviours to keep in mind when writing rules:

- **OBS bucket deletion:** Terraform's Huawei Cloud provider treats a
  refused `obs:bucket:deleteBucket` as already deleted and drops the
  bucket from state. The bucket is still safe in WeiStack; bring it back
  into state with `terraform import`, or protect buckets with Terraform's
  `prevent_destroy`.
- **Actions run during `terraform apply` create steps:** Gating tag
  actions, agency role grants or policy attachments, or security group
  rule deletes can cause Terraform to taint and recreate resources in a
  loop. `weistack approvals rules test` warns when a rule matches these.

### What a rule does not hold back

Some calls also let go of something, or change a setting, on their way. What is let go still exists afterwards and can be attached again. A rule on the action in the second column does not hold back the call in the first; add a rule on the call itself.

| Call | What it also does, and the action that would do it alone |
|---|---|
| Delete a server (`ecs:cloudServers:deleteServers`) | lets go of EIPs it does not delete (`eip:publicIps:disassociateInstance`) and detaches data disks it does not delete (`ecs:cloudServers:detachVolume`) |
| Delete a load balancer (`elb:loadbalancers:delete`) | lets go of its EIPs (`eip:publicIps:disassociateInstance`) |
| Delete an SNAT or DNAT rule, or change its EIP (`nat:snatRules:delete`, `nat:snatRules:update`, `nat:dnatRules:delete`, `nat:dnatRules:update`) | lets go of an EIP that no other rule uses (`eip:publicIps:disassociateInstance`) |
| Add or delete tags of a load balancer or a listener in a batch (`elb:loadbalancerTags:create`, `elb:listenerTags:create`) | deletes tags (`elb:loadbalancerTags:delete`, `elb:listenerTags:delete`): Huawei Cloud has one action for the batch call |
| Delete a pool (`elb:pools:delete`) | listeners and L7 policies that send traffic to it lose their target |
| Delete a user, a group, an agency or a custom role (IAM) | ends its memberships, grants and policy attachments |
| Make a version of a secret (`csms:secret:createVersion`) | removes the oldest version when there are too many, and moves the version stages |
| Upload or copy an object (`obs:object:putObject`) | replaces the object of that name; a rule on `obs:object:deleteObject` alone does not hold it back |

The same effect can have more than one action, one for each API: `kps:SSHKeyPair:delete` and `ecs:serverKeypairs:delete`, or the classic and the 5.0 actions of IAM. Name both in a rule.

## Commands

All commands accept standard flags (such as `-tls-dir`, `-port`, and
`-output json`). With the [system service](service.md), pass `-service`
under `sudo`.

| Command | Purpose | `-service` |
| --- | --- | --- |
| `weistack approvals rules starter` | Print the starter rules JSON to stdout and notes to stderr (offline) | no |
| `weistack approvals rules test -f FILE [-uncovered] [-baseline FILE\|starter] [-strict]` | Validate a rules file, show warnings, gaps, coverage and baseline diff (offline; `-f -` reads stdin) | no |
| `weistack approvals rules apply FILE` | Validate, show analysis and rule diff, save to the authority directory, and wait for a running server to adopt the new epoch (`-` reads stdin) | yes (`-` only) |
| `weistack approvals rules show` | Print the active `rules.json` byte for byte, or `No rules.` on stderr | yes |
| `weistack approvals status` | Show mode, availability, rule count, epoch, and waiting approvals | yes |
| `weistack approvals init [-reset]` | Create the authority record, or with `-reset` remove all rules after typing `yes` | yes |
| `weistack approve ID [-deny]` | Inspect a waiting request and type `yes` to approve it, or `-deny` to deny it immediately. Once there is a passkey it only denies | yes |
| `weistack approvals enroll [-approver USER]` | Print a code to make a [passkey](#approve-with-a-passkey) with. `USER` is who approves with it: without `-approver`, who runs the command, or ran `sudo` | yes |
| `weistack approvals list` | Show the passkeys | yes |
| `weistack approvals revoke ID` | Remove a passkey | yes |
| `weistack approvals recover [-approver USER]` | Remove every passkey, and print a code for a new one | yes |

Typical workflow with the system service:

```bash
# 1. Generate and test a rules file offline
weistack approvals rules starter > rules.json
weistack approvals rules test -f rules.json

# 2. Apply it to the installed service (stdin only under -service)
sudo /usr/local/bin/weistack approvals rules apply - -service < rules.json

# 3. Inspect waiting approvals and approve one
sudo /usr/local/bin/weistack approvals status -service
sudo /usr/local/bin/weistack approve ap-7k2m9qxw4tzb6c3d -service
```

On macOS, the program is `/usr/local/libexec/weistack/weistack`. Without the
service, run `weistack` without `sudo` and `-service`, and pass the same
`-tls-dir` and `-port` flags the server uses.

Times are in UTC. A user who cannot read the administrator's keys gets
`no administrator keys that this user can read in DIR`, with the command to
run instead. `weistack approvals init -reset` ends with
`No approval rules are in force now.` when a server runs. It keeps the
passkeys' mode: rules applied later need a passkey again.

With `-approvals=deny` (or `WEISTACK_APPROVALS=deny`), every call that
matches a rule is answered immediately with `403 WeiStack.0904` and no
pending approval is kept. This is useful in CI where no person is present
to approve calls.

## Going back to v0.7

WeiStack v0.7 and older know neither approval rules nor passkeys. On a Linux system
service where approvals have been used, a systemd drop-in
(`/etc/systemd/system/weistack.service.d/approvals.conf`) stops v0.7 and
older from starting silently.

| Where | Going back to v0.7 |
| --- | --- |
| Linux service | does not start, also when v0.7 is installed from another path |
| macOS service | **silent.** launchd has no drop-ins. A flag in the plist would work only until v0.7's own `service install` writes the plist again |
| without the service, or in a container | **silent.** Nothing that v0.7 reads could stop it |
| root removes the drop-in | silent, and meant so |

Where an older version starts, calls that waited for a person go through.
Your rules stay in `<tls-dir>/authority/`, and count again once you return
to a version that knows them. See [service](service.md#approvals-witness-missing-record-and-systemd-drop-in)
for how to remove the drop-in on purpose.

Once the [audit log](audit.md) has events of approvals, v0.7's
`weistack audit verify` calls it edited (`the record was edited`), because
v0.7 does not know those events. That alone does not mean that anything is
wrong with the log: check it with the newer version.

## Errors

All approval refusals return HTTP `403` in the service's own error
envelope, with `X-WeiStack-Hint`.

| Code | Meaning |
| --- | --- |
| `WeiStack.0901` | Approval needed; the message includes the approval ID, and the `approve` command or, with a passkey, the page. Retry the exact same request once approved |
| `WeiStack.0902` | Approval is still waiting for a person; the message includes the same command |
| `WeiStack.0903` | A person denied this request; the same request is refused for 10 minutes |
| `WeiStack.0904` | Approval cannot be given here (see reasons below); only the administrator can make the call |
| `WeiStack.0905` | Too many requests waiting for approval (20 per caller identity, 100 server-wide) |

The command or page in `WeiStack.0901` and `WeiStack.0902` is for the machine where
WeiStack runs, which may not be the caller's:

| WeiStack runs | Command |
| --- | --- |
| from a terminal, on Linux, macOS or Windows | `weistack approve ID`, with `-host` and `-port` if they are not the default ones |
| as the Linux service | `sudo /usr/local/bin/weistack approve ID -service` |
| as the macOS service | `sudo /usr/local/libexec/weistack/weistack approve ID -service` |
| in WeiStack's container image | `/weistack approve ID`, in the container: `docker exec -it CONTAINER /weistack approve ID` |

For the service it names the installed program by its full path, wherever
that is, because `sudo` may not find it by its name. If a WeiStack without
the service was started with `-tls-dir` or with the administrator's keys, the
message says to add them, but not what they are.

Closed list of `WeiStack.0904` reasons:

- `approvals are off on this server (-approvals=deny)`
- `approvals are not available on this server now`
- `the request is too large to show`
- `the request cannot be shown`
- `it is a pre-signed URL`
- `it is a high-risk request, which only a passkey can approve`
- `WeiStack cannot tell exactly which resource it acts on`
- `it names a resource that does not exist`
- `it acts on more than 100 resources; send smaller batches`

## Service notes

### Servers, disks, EIPs and users

A person is shown everything that these calls delete or attach, and a
rule on any of it holds the call back, as a rule on the call itself does:

| Call | What is shown with it |
| --- | --- |
| Delete a server | the disks and EIPs that go with it, their snapshots, and bandwidths that only those EIPs use |
| Delete a disk | its snapshots |
| Create a disk | the server that `server_id` names; the `evs/default` KMS key, if the disk is encrypted with it and the call makes it |
| Delete an EIP, or put it into a shared bandwidth | the bandwidth that only this EIP uses |
| Create an EIP | the server or port that it goes to, and the shared bandwidth that it joins |
| Update an EIP | that the update attaches it, or lets go of it |
| Delete a user | the user's access keys |

The key is shown only for a person to know: a rule on a KMS action does not
hold back the create of a disk. If another call makes the key while the
create waits, the create needs a new approval.

Deleting a server destroys only what was there when the call was accepted.
If a disk gets a snapshot after that, or another EIP is bound, WeiStack
detaches it and keeps it. The same goes for a disk that two servers share
while both are being deleted by separate calls.

A rule on `eip:publicIps:disassociateInstance` or
`ecs:cloudServers:detachVolume` does not hold back the delete of a server
that lets go of an EIP or a data disk without deleting it. Name
`ecs:cloudServers:deleteServers` too.

Creating a policy version with `set_as_default` is refused with
`WeiStack.0904` when a rule names it or
`iam:policies:setDefaultVersionV5`.

### Objects (OBS)

Another object can take the place of one while a person looks at it, so
an approval is for the object that is under the key now. One written
since, even with the same bytes, needs a new approval. A person is shown
the bucket, with its creation time, and:

| Call | What is shown with it |
| --- | --- |
| Delete an object, or a batch of them (`obs:object:deleteObject`) | for each key, the size and the time of the object that is deleted, or that nothing is there |
| Upload an object (`obs:object:putObject`) | the object that is replaced, or that nothing is there; and the size, content type and SHA-256 of the new one |
| Copy an object (`obs:object:putObject`, and `obs:object:getObject` for its source) | the object that is replaced, or that nothing is there; and the source. Both are shown, whichever of the two actions a rule names |
| Start a multipart upload (`obs:object:putObject`) | that nothing is replaced yet |
| Upload a part (`obs:object:putObject`) | the upload, and the size of the part that is replaced, if any |
| Finish a multipart upload (`obs:object:putObject`) | the object that is replaced, and the upload with the number of parts used, their size, and how many other parts are dropped |
| Delete a bucket (`obs:bucket:deleteBucket`) | the bucket; one made again under its name needs a new approval |

- A rule on `obs:object:deleteObject` does not stop
  `obs:object:putObject` from overwriting an object; name both to hold
  back overwrites as well. Every upload then waits for a person, also one
  to a new key.
- Beside an object stands a `version`. It changes with each write, and is
  not the SHA-256 of the content.
- A copy needs a new approval when its source or the object that it
  replaces has changed. A rule on `obs:object:putObject` is enough for
  that. One on `obs:object:getObject` also refuses every plain read.
- An upload with SSE-KMS needs two approvals: one for the object, and
  then one that also has the key (`kms:cmk:createDataKey`). When the
  project has no default key yet, and the upload names none, it is refused
  with `WeiStack.0904` even after its approval. The administrator makes
  the key with one such upload.
- A batch delete is approved as a whole, before the first object goes. It
  can have at most 50 keys, because each counts twice towards the limit
  of 100 targets.
- These are refused with `WeiStack.0904` when a rule names them, and only
  the administrator can make them: an upload over 16 KiB; one that is sent
  in chunks (`aws-chunked`); one that is not a JSON or XML document and
  has a query, other than the `x-id=PutObject` of the AWS SDKs; a part
  over 16 KiB, or one that is not a JSON or XML document; reading an
  object, other than as the source of a copy; listing the parts of a multipart
  upload; aborting one; and a call that names a bucket, a copy source, an
  upload or a part that is not there. So a multipart upload with any
  other part cannot be approved from start to end.
- Any other OBS request that a rule names is refused when its body is not
  one JSON or XML document of at most 16 KiB, such as a bucket
  configuration or a batch delete.
- What Config writes to its bucket is not held back by a rule on
  `obs:object:putObject`; name `rms:trackerConfig:put` too to gate where
  Config writes.

### Publishing and topics (SMN)

A person is shown what these calls reach or delete, and a rule on
`smn:topic:deleteSubscription` holds back deleting a topic that has
subscriptions:

| Call | What is shown with it |
| --- | --- |
| Publish a message (`smn:topic:publish`) | the topic, each confirmed HTTP or HTTPS recipient left by `message_attributes` and template matching (protocol and host only, never path, query, or credentials), and each message template used (name, protocol, byte length, and hash; never its text) |
| Delete a topic (`smn:topic:delete`) | the topic and every subscription belonging to it (protocol and host for HTTP or HTTPS, and protocol with a masked address for other protocols) |

For each recipient, a person sees only the protocol and host (with port,
if any) for HTTP and HTTPS endpoints, the domain (`***@domain`) for
e-mail, the last four digits (`***1234`) for telephone numbers, and
`***` for other addresses, never paths, queries, credentials, or full
addresses.

- Publishing builds its delivery plan once, confirms it, and sends only
  that plan. Adding or removing a matching recipient, editing a used
  template, or recreating the topic under the same name requires a new
  approval. A subscription confirmed after the plan is made receives
  nothing from that publish.
- A publish request whose body cannot be planned (invalid fields or a
  missing template) is refused with `WeiStack.0904` when a rule matches
  `smn:topic:publish`, rather than the service's `400` or `404`.
- A publish that a person would not see as it is sent is refused with
  `WeiStack.0904` too: a template variable with a name whose value is
  hidden, such as `secret` or `password`; a name twice in
  `message_structure`; or a text that SMN ignores, such as `message`
  beside `message_structure`, or in `message_structure` an empty text or
  one under a name that SMN does not document, such as `HTTPS`.
- The 100-entry approval limit includes the target and the topic's own
  entry, so a publish with no template can be approved for at most 98
  recipients (fewer when templates are used).
- Notifications sent internally by Config are not held back by a rule on
  `smn:topic:publish`; name `rms:trackerConfig:put` too to gate where
  Config sends them.
- Deleting a topic also drops its queued deliveries and leaves trackers
  that name it without a topic; those are not listed.

### Trackers and notifications (CTS)

A person can approve these calls. An approval is for the tracker, the
notification, the bucket and the topic that there were when it was given.
One made again under the same name needs a new approval.

| Call | What is shown with it |
| --- | --- |
| Create a tracker (`cts:tracker:create`) | the new tracker's name, the OBS bucket it follows, and the bucket its traces go to |
| Update a tracker (`cts:tracker:update`) | the tracker (or `no system tracker yet`), the bucket it follows, and the bucket its traces go to, also when the request does not name them; a bucket that is no longer there, or no longer this account's, is shown so. A bucket that its traces stop going to is `also released` |
| Create or update a notification (`cts:notification:create`, `cts:notification:update`) | the notification and its SMN topic. A topic that it stops using is `also released` |
| Delete trackers or notifications (`cts:tracker:delete`, `cts:notification:delete`) | each one that goes, whether the request names it, its type, or nothing (every data tracker) |

- A tracker with `is_obs_created` makes its bucket. A rule on
  `obs:bucket:createBucket` holds that call back too, and the new bucket
  is shown as `also made`. If somebody else makes the bucket first, the
  approval cannot be used for it.
- A project's system tracker is stored the first time somebody looks at
  the trackers or changes them. An update approved before that needs a new
  approval after it. A call that is held back makes neither the tracker nor
  the bucket.
- Fields that CTS ignores are shown in the request's body like the others.
  A data tracker is made enabled and without encryption, whatever
  `status`, `is_support_trace_files_encryption` and `kms_id` say.
- CTS stores the names of buckets and topics. After the call, the tracker
  or notification uses whatever has that name.
- A call that names something WeiStack cannot find is refused with
  `WeiStack.0904`: a bucket that does not exist or is another account's, a
  topic that the project does not have, or a FunctionGraph function
  (`urn:fss:...`). So is a call that CTS itself would refuse, such as one
  for a tracker that does not exist, or for a new bucket whose name OBS
  does not take or that is beyond the bucket quota. So is deleting a system
  tracker that is not stored yet.
- The users and groups in `notify_user_list` are only shown as part of the
  request's body. WeiStack does not check that they exist.

### Key pairs (KPS)

A person is shown what these calls bind or delete:

| Call | What is shown with it |
| --- | --- |
| Bind a key pair to a server, or many at once (`kps:SSHKeyPair:bind`) | the key pair, and each server with the key pair that it has now |
| Unbind a key pair (`kps:SSHKeyPair:unbind`) | the key pair that the server has now, which the rule names |
| Delete a key pair (`kps:SSHKeyPair:delete`, and on the ECS route `ecs:serverKeypairs:delete`) | the key pair |

- A key pair is known by its public key. One that was deleted and made
  again under the same name has another one and needs a new approval, and so
  does a server that got another key pair since. One that was deleted and
  imported again with the same public key is the same key pair.
- A batch waits as one: a rule on one of its key pairs holds back all of
  it, and until it is approved it binds nothing.
- A bind runs after the call has been answered. If the key pair is gone or
  has another public key by then, the bind fails with `KPS.4016` and the server keeps
  what it had.
- What cannot be found cannot be approved: a bind that names a key pair or
  a server that does not exist, and an unbind from a server whose key pair
  was deleted, get `WeiStack.0904` when a rule matches.
- The password or private key of the server that a bind or unbind sends is
  not shown.
- The new key pair of `kps:SSHKeyPair:create` can be approved; creating one
  on the ECS route (`ecs:serverKeypairs:create`) gets `WeiStack.0904` when
  a rule matches.

### Creating a server (ECS)

A person is shown what a new server gets that exists already. A rule on
the action in brackets holds the call back, as a rule on
`ecs:cloudServers:createServers` does:

| What the request has | What is shown with it |
| --- | --- |
| `key_name` | the key pair |
| `publicip.id` (`eip:publicIps:associateInstance`) | the EIP |
| `publicip.eip` with the ID of a shared bandwidth (`eip:bandwidths:insertPublicIps`) | the bandwidth |
| no `security_groups` | the project's `default` security group, or that this call makes it |
| a disk with `__system__encrypted` and no `__system__cmkid` | that this call makes the project's `evs/default` KMS key, if it does |

- The key pair and the `default` group are found by their names. If another
  one has the name when the approval is used, the call needs a new one. So
  it does if another call made the `default` group since.
- A call that is held back, or refused for a quota of servers or vCPUs,
  makes neither the group nor the KMS key.
- An EIP that is given by its address, and a key pair, an EIP or a bandwidth
  that does not exist, get `WeiStack.0904` when a rule matches.
- An approval to create a server on an EIP that is already bound is used up,
  and the call then fails.
- The new server keeps the key pair's name only. What later has that name is
  not looked at.
- Disks, new EIPs and new bandwidths come with a server without asking for
  `evs:volumes:create`, `eip:publicIps:create` or `eip:bandwidths:create`,
  and its key pair without asking for `kps:SSHKeyPair:bind`. Name
  `ecs:cloudServers:createServers` too.

### Load balancers (ELB)

A person is shown everything that these calls delete, attach or join, and
a rule on any of it holds the call back, as a rule on the call itself
does:

| Call | What is shown with it |
| --- | --- |
| Force-delete a load balancer (`/force-elb`, `elb:loadbalancers:delete`) | its listeners, their L7 policies and rules, and its pools, members and health monitors |
| Force-delete a listener (`/force`, `elb:listeners:delete`) | the L7 policies on it and those on other listeners that redirect to it, together with their L7 rules |
| Cascade-delete a pool (`/delete-cascade`, `elb:pools:delete`) | its members and health monitor |
| Delete an L7 policy (`elb:l7policies:delete`) or update one with `rules` (`elb:l7policies:update`) | the L7 rules removed or replaced, each shown with all it matches (such as `PATH STARTS_WITH /api`) |
| Create a load balancer (`elb:loadbalancers:create`) | an existing EIP bound via `publicip_ids` (`eip:publicIps:associateInstance`), or a shared bandwidth joined by a new EIP (`eip:bandwidths:insertPublicIps`) |

- Ordinary deletes of a load balancer, listener or pool refuse while
  children exist and list no dependents.
- Updating an L7 policy with `rules` checks and confirms the replaced
  rules before writing the policy; when refused, neither the policy nor
  its rules change. A name-only update is not held back by a rule on
  `elb:l7rules:delete`.
- Member rules match `elb:<region>:<account>:member:<pool_id>/<member_id>`
  and L7 rule rules match
  `elb:<region>:<account>:l7rule:<policy_id>/<rule_id>`, so a rule can
  limit itself to one pool's members or one policy's rules.
- What changes rather than being deleted is not listed: listeners and L7
  policies that lose a deleted pool as their target, and EIPs unbound
  when a load balancer is deleted. Name `elb:pools:delete` or
  `elb:loadbalancers:delete` to hold those back.
- Creating a load balancer with a new EIP is not held by a rule on
  `eip:publicIps:create` or `eip:bandwidths:create`; name
  `elb:loadbalancers:create` too.
- An approval to create a load balancer on an EIP that is already bound is
  used up, and the call then fails with `409`: the person sees the EIP, not
  that it is bound.

### Security groups and NAT (VPC and NAT)

A person is shown everything that these calls delete or attach, and a
rule on any of it holds the call back, as a rule on the call itself
does:

| Call | What is shown with it |
| --- | --- |
| Delete a security group (`vpc:securityGroups:delete`, v1 or v3) | its own rules and other groups' rules that name it as `remote_group_id` (`vpc:securityGroupRules:delete`), each shown with direction, protocol, port, remote and group, such as `in tcp 22 from 0.0.0.0/0, of group web`. Another group is shown with its ID, because names can repeat |
| Create an SNAT rule (`nat:snatRules:create`) or DNAT rule (`nat:dnatRules:create`, single or batch) | each EIP that the call holds (`eip:publicIps:associateInstance`) |
| Update an SNAT rule (`nat:snatRules:update`) or DNAT rule (`nat:dnatRules:update`) | each EIP that the rule does not hold already (`eip:publicIps:associateInstance`), or `takes no other EIP`; and the addresses that the rule lets go of |

- Updating an SNAT rule resolves each address in `public_ip_address` to
  its EIP ID and holds that exact ID; if the EIP is deleted and its
  address is given to a new EIP before the approval is used, WeiStack
  asks for a new approval and holds nothing. A list that WeiStack
  cannot resolve (an address that no EIP has, one named twice, none, or
  too many) is refused with `WeiStack.0904` when a rule matches.
- When the EIPs that a NAT rule holds change after the approval of an
  update, the update needs a new approval.
- An EIP that an update lets go of stays attached while another rule of
  the gateway uses it: what is shown is about the rule, not the gateway.
- An approval to attach an EIP that something else holds is used up, and
  the call then fails: the person sees the EIP, not that it is in use.
- Updates that attach no new EIP (such as changing only the description
  or keeping the same EIPs) are not held back by a rule on
  `eip:publicIps:associateInstance`.
- A batch DNAT creation across one or more gateways confirms all EIPs
  together before holding any; when refused, no EIP is held and no rule
  is created.
- Requests with `global_eip_id` answer `501` before any approval hold on
  EIP attachment.
- An approval rule can limit itself to one security group rule, with the
  resource `vpc:<region>:<account>:securityGroupRule:<rule_id>`, or to one
  EIP, with `vpc:<region>:<account>:publicip:<eip_id>`.
- Letting go of an EIP when a NAT rule is deleted or switched to another
  EIP is not held back by a rule on
  `eip:publicIps:disassociateInstance`; name `nat:snatRules:delete`,
  `nat:snatRules:update`, `nat:dnatRules:delete` or
  `nat:dnatRules:update` to hold those back.
