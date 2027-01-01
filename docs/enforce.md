# Checking credentials (`-iam=enforce`)

By default WeiStack accepts any credentials: any access key and secret key
work, and signatures are not checked. That keeps setups simple, but it
also means a client that signs wrongly, or uses the wrong keys, works
against WeiStack and fails against Huawei Cloud.

With `-iam=enforce` WeiStack checks every request to an emulated service
the way Huawei Cloud does. The signature must be valid and made with a key
WeiStack knows, or the request must carry a valid IAM token; and the
caller's permissions, the policies IAM grants it, must allow the
operation. A failure gets the error Huawei documents for it, so your
client's error handling sees what it would see in the cloud.

```bash
weistack -iam=enforce
# or
WEISTACK_IAM=enforce weistack
```

On Windows PowerShell:

```powershell
weistack -iam=enforce
# or
$env:WEISTACK_IAM = "enforce"
weistack
```

The banner and the start log show the mode. Enforcement checks **who** is
calling and **what they may do**: see [Permissions](#permissions).

## Which credentials work

- **The administrator's keys.** They are generated on first start and kept
  beside the CA, so they stay the same across restarts. The banner shows
  them, and `weistack credentials` prints them as shell exports for the SDKs
  and Terraform:

  ```bash
  eval "$(weistack credentials)"
  ```

  On Windows PowerShell:

  ```powershell
  $creds = weistack credentials -output json | ConvertFrom-Json
  $env:HUAWEICLOUD_SDK_AK = $creds.access_key
  $env:HUAWEICLOUD_SDK_SK = $creds.secret_key
  $env:HW_ACCESS_KEY = $creds.access_key
  $env:HW_SECRET_KEY = $creds.secret_key
  ```

  To fix them, for example in CI, set `WEISTACK_ADMIN_ACCESS_KEY` and
  `WEISTACK_ADMIN_SECRET_KEY` (or `-admin-access-key` and
  `-admin-secret-key`).
- **IAM users' access keys**, created through IAM
  ([access keys](services/iam.md#access-keys)): active keys of enabled
  users. An inactive key, or a key of a disabled user, is refused.
- **IAM tokens** from WeiStack's IAM (`POST /v3/auth/tokens`), sent in
  `X-Auth-Token`. Signing in with a password needs no credentials.

- **Temporary credentials** from IAM or STS
  ([temporary credentials](services/iam.md#temporary-credentials)), with
  their security token in `X-Security-Token` (OBS: `x-obs-security-token`
  or `x-amz-security-token`, also in a pre-signed URL). A missing, invalid
  or expired security token makes the key unknown. Temporary keys are not
  locked out after failed signatures.

Besides signing in, only SMN's public routes need no credentials, as
Huawei documents them: `GET` on
`/rest/v2/notifications/subscription/confirm` and
`/rest/v2/notifications/subscription/unsubscribe` (the links a
subscriber opens), and `/smn/{certificate_id}` and
`/v2/notifications/certifications/download/{certificate_id}` (the
certificate that signs deliveries), after the `/smn` prefix when SMN is
addressed by path. The path must match exactly: no `.`, `..` or empty
segment, and no percent-encoding it does not need. The same holds over
`-lan`.

The CI suites drive permissions with the SDK too: a user in a group with
`VPC ReadOnlyAccess` lists VPCs but cannot create one, an attached IAM 5.0
`Deny` overrides the group's `Allow`, and IAM, STS and OBS refuse with
their own codes.

## Buckets made without a key

By default an unsigned request can create an OBS bucket, and so can an
access key WeiStack does not know. Such a bucket belongs to no account, so
after a restart with `-iam=enforce` every request for it gets 403
`AccessDenied`, the administrator's included. The administrator can adopt
these buckets for the primary account:

```bash
weistack obs adopt -dry-run    # list them all; nothing changes
weistack obs adopt my-bucket   # adopt one, or several by name
weistack obs adopt -all        # adopt every one that can be
```

The dry run works in both modes, so you can look before you restart with
`-iam=enforce`. It says where each bucket stands:

| Status | Meaning |
| --- | --- |
| `would_adopt` | Made without a key, or with a key no account has: adopting takes it |
| `adopted` | Adopted already |
| `key_active` | The key that made it is now an account's. It cannot be adopted, and nobody reaches it |
| `key_inactive` | The key that made it is an account's inactive key. It cannot be adopted |
| `account_owned` | An account made it (shown only when you name it) |
| `not_found` | There is no such bucket (shown only when you name it) |

Give the command the flags the server was started with. From then on the
bucket is the primary account's, in both modes: it is listed with the
account's own, IAM policies decide who may use it, and it counts in the
bucket quota (adopting is never refused by the quota, but the next bucket
you create may be). Whoever made it without a known key no longer reaches
it, and there is no command to undo this.

- Adopting works only under `-iam=enforce`, and only with the administrator's
  own key: not with temporary credentials, nor as an IAM user or an agent.
- A bucket that belongs to an account is refused, and so is one whose key
  has since become an account's, active or not. If a name you give is
  refused, none is adopted.
- Anyone who could reach WeiStack in the default mode could have made
  these buckets. Look at what a bucket holds before you rely on it.
- The audit log gets a `bucket.adopting` event for each, before anything
  changes. If one cannot be written, the answer is 503 `WeiStack.0503` and
  no bucket is adopted: free disk space, restart WeiStack, and run the
  command again.
- An older release ignores the adoption: it treats the bucket as before.

## What is checked

| Signature | Sent by | Where |
| --- | --- | --- |
| `SDK-HMAC-SHA256` | Huawei's SDKs, the Terraform provider, KooCLI | Every service but OBS |
| IAM token (`X-Auth-Token`) | Clients that sign in with a password | Every service but OBS |
| OBS (`OBS AK:signature`) and S3 v2 (`AWS AK:signature`) | Huawei's OBS SDKs, older S3 tools | OBS, in the `Authorization` header or a pre-signed URL |
| S3 signature version 4 (`AWS4-HMAC-SHA256`) | AWS SDKs and CLI, the OBS SDK's v4 mode | OBS, in the `Authorization` header or a pre-signed URL |

For OBS uploads, WeiStack also checks:

- each chunk's signature in an `aws-chunked` upload
  (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`), as it arrives;
- that a body matches the SHA-256 its client declared in
  `x-amz-content-sha256`.

Either failure ends the upload, and nothing is stored.

An OBS request with an `x-obs-*` or `x-amz-*` header its signature does
not cover is refused (`SignatureDoesNotMatch`). A signature version 4
covers the headers it lists, an OBS one the `x-obs-*` headers, an S3 v2
one the `x-amz-*` headers. The few headers that Huawei's OBS SDK sends
unsigned are accepted in header-signed requests, and ignored:
`x-amz-request-payer` with an OBS signature; `x-obs-bucket-type`,
`x-obs-expires`, `x-obs-fs-file-interface`,
`x-obs-grant-read-delivered` and `x-obs-grant-full-control-delivered`
with an S3 v2 one.

**Your clock matters.** A request signed more than 15 minutes from
WeiStack's clock is refused, as on Huawei Cloud. A pre-signed URL works
until it expires.

The CI suites drive enforcement with Huawei's Go SDK, the OBS SDK for Go,
the AWS SDK for Go v2 and the Terraform provider, against signatures those
clients make themselves.

## Errors

Every service but OBS answers as Huawei's API gateway does: 401 with
`{"error_msg", "error_code", "request_id"}`.

| Code | Message | When |
| --- | --- | --- |
| `APIGW.0301` | `Incorrect IAM authentication information: verify aksk signature fail` | A wrong signature, or a clock more than 15 minutes off |
| `APIGW.0301` | `Incorrect IAM authentication information: Get secretKey failed,ak:<AK>,err:ak not exist` | An unknown or inactive key, or a disabled user's |
| `APIGW.0301` | `Incorrect IAM authentication information: decrypt token fail` | An unknown token, or one that has ended |
| `APIGW.0301` | `Incorrect IAM authentication information: AK access failed to reach the limit,forbidden.` | A locked key (see below) |
| `APIGW.0307` | `The token must be updated.` | An expired token |
| `APIGW.0305` | `Incorrect authentication information.` | No credentials |

OBS answers with its own codes, in its XML envelope:

| Code | Status | When |
| --- | --- | --- |
| `InvalidAccessKeyId` | 403 | An unknown or inactive key, or a disabled user's |
| `SignatureDoesNotMatch` | 403 | A wrong signature, or a chunk of an upload with a wrong one |
| `RequestTimeTooSkewed` | 403 | A clock more than 15 minutes off |
| `AccessDenied` | 403 | No credentials, no date, or an expired pre-signed URL |
| `TooManyWrongSignature` | 400 | A locked key |
| `ContentSHA256Mismatch` | 400 | A body that does not match its `x-amz-content-sha256` |

**Lockout.** As Huawei documents, more than five wrong signatures in a row
lock a key for five minutes; a right one clears the count, and a
request refused for its date does not count. The
administrator's key is never locked, so a typo in CI cannot lock you out
of the emulator.

## Permissions

Once a caller is known, the operation's IAM action must be allowed. Each
operation has the action Huawei documents for it, in each service's
"Identity Policy-based Authorization" table and on its API page: listing
VPCs is `vpc:vpcs:list`, creating servers `ecs:cloudServers:createServers`
(in classic policies also its alias, `ecs:cloudServers:create`).

**Who holds everything:** the administrator's keys, the account's root
user, and the members of the built-in `admin` group. Add an IAM user to
`admin` to make it an administrator. Everything is within the caller's own
account: a request on another account's project is refused to everyone,
the administrator included (see [IAM: accounts](services/iam.md#accounts)).

**Everyone else holds what IAM grants them:**

- Classic permissions (system-defined, such as `VPC ReadOnlyAccess`, or
  custom) granted to the user's groups, by scope, as on the console:
  - granted for global services (the domain): OBS, IAM, EPS and STS;
  - granted in a project: requests in that project;
  - granted for all projects: requests in every project;
  - granted in the default enterprise project (`0`): every service but IAM.
- IAM 5.0 identity policies attached to the user or its groups, everywhere.

**Temporary credentials** hold what their user or assumed agency holds
(an agency: the classic roles granted to it, by the same scopes, and the
identity policies attached to it), narrowed by the session policies they
were issued with: a request must be allowed by both, even for a root
user's or the administrator's. STS's session policies apply to every
service; classic IAM's, as Huawei documents, to OBS only.

**A KMS grant** lets its grantee use a key without a policy that allows it;
a `Deny` that applies to the grantee still wins, and an STS session policy
must allow it too (see [KMS: grants](services/kms.md#grants)).

Evaluation follows Huawei's documented rules: a request is denied unless a
statement allows it, and a `Deny` anywhere wins. Once policy allows a
request, optional [approval rules](approvals.md) can hold it back until
the administrator approves that exact call. Statements may name
resources (`vpc:*:*:vpc:<id>`, `obs:*:*:object:my-bucket/logs/*`) and use
conditions with the global keys `g:UserId`, `g:UserName`, `g:DomainId`,
`g:DomainName`, `g:ProjectId`, `g:ProjectName`, `g:CurrentTime`,
`g:SourceIp` and `g:MFAPresent` (always `false`), and with the keys on
[tags](#tag-conditions) and [disk encryption](#encryption-keys-of-disks);
[most others](#not-covered) are absent, so an `...IfExists` condition on
them holds and a plain one does not.

A user's permissions are gathered once per scope and kept until a change
is made through IAM, which takes effect on the next request. Evaluating
them costs about a microsecond per request.

Huawei does not publish the statements of its system-defined permissions,
only what each allows. WeiStack's are written to match those tables (see
[IAM: permissions](services/iam.md#permissions)), and tested against them.

Some operations need no permission, as Huawei documents: signing in,
listing one's own projects and domains, changing one's own password and
contact details, reading oneself, managing one's own access keys, polling
an ECS job, and asking STS who one is.

In the classic IAM API a user may do the following for itself even where a
policy denies it: create, list, read, update and delete its own permanent
access keys, get temporary ones, read its own details, login protection,
groups and projects, and change its own password and contact details. The
IAM 5.0 access key operations follow policies.

**A new IAM user can do almost nothing until you grant it something.** This
includes the SDKs' automatic discovery of the project ID
(`GET /v3/projects`, `iam:projects:list`): give such a user's clients the
project ID, as Huawei advises, or grant it the permission.

### Tag conditions

IAM 5.0 policies can use `g:ResourceTag/<key>`, `g:RequestTag/<key>` and
`g:TagKeys`, as Huawei documents them:

- A key is present only for the actions whose service's authorization
  table lists it, and only when the resource has tags or the request
  passes them. The tag key in `g:ResourceTag` and `g:RequestTag` is
  case-insensitive.
- `g:ResourceTag` applies to the resource types the action lists. For an
  action that lists some types, conditions on `g:ResourceTag` are out of
  play for the others: with `Resource: "*"`, "allow creating subnets in
  VPCs tagged `team=x`" and "deny creating subnets unless the VPC is
  tagged `team=x`" both work. For an action that lists `g:ResourceTag`
  for no type (ECS's tag writes, for example), the key is absent, so an
  Allow conditioned on `g:ResourceTag` does not grant it.
- `g:RequestTag` covers every tag a request stores, adds or removes. For
  the actions that supply it on deletes, a delete presents the stored
  value, whatever the request sends (VPC's tag deletes supply only
  `g:TagKeys`). An overwrite presents both the stored value and the new
  one, so an Allow must hold for both, and a Deny fires on either.
- If a resource or request has one key in two cases (`env` and `ENV`),
  an Allow's condition must hold for both values and a Deny's for either,
  and a `${...}` variable on that key makes an Allow inapplicable and a
  Deny apply. Huawei's page lets either value satisfy an Allow; WeiStack
  fails closed instead.
- `g:TagKeys` holds the keys as sent; since tag keys are otherwise
  case-insensitive, compare it with `StringEqualsIgnoreCase`.
- Classic policies (versions 1.0 and 1.1) do not see these keys.
- Tags come from the resource's own service. A request is refused if a
  tag lookup fails, or names another account's resource (other than a KMS
  key granted to the caller).
- A service supplies these keys once its tag support ships (the release
  notes say which); until then its tag-conditioned Allows grant nothing.
  IAM users and agencies, and OBS buckets, have no tags in WeiStack.
- A tag change on a parent between the check and the operation is not
  re-checked: on another service's resource (a VPC retagged while a NAT
  rule is created in it), or on the parent of a resource being created
  (a VPC retagged while a subnet is created in it). A tag write on the
  resource itself is checked on the version it writes.

### Encryption keys of disks

An IAM 5.0 policy can say which KMS key a disk may use, or that it must be
encrypted, with these condition keys on the action that creates or attaches
the disk:

| Key | Type | Actions |
| --- | --- | --- |
| `evs:Encrypted` | Boolean | `evs:volumes:create`, `ecs:cloudServers:createServers`, `ecs:cloudServers:attach` |
| `evs:KmsKeyId` | String | `evs:volumes:create` |
| `ecs:KmsKeyId` | String, multivalued | `ecs:cloudServers:createServers`, `ecs:cloudServers:attach` |

This policy allows volumes and servers only when every disk is encrypted
with one key:

```json
{"Version": "5.0", "Statement": [
  {"Effect": "Allow", "Action": ["evs:volumes:create"],
   "Condition": {"StringEquals": {"evs:KmsKeyId": ["<key-id>"]}}},
  {"Effect": "Allow", "Action": ["ecs:cloudServers:createServers"],
   "Condition": {"ForAllValues:StringEquals": {"ecs:KmsKeyId": ["<key-id>"]},
                 "Bool": {"evs:Encrypted": ["true"]}}}
]}
```

- **No KMS permission is needed or checked** to create an encrypted disk or
  DB instance. Huawei's authorization pages for
  [ECS](https://support.huaweicloud.com/intl/en-us/usermanual-permissions/iam_11_0007.html),
  [EVS](https://support.huaweicloud.com/intl/en-us/usermanual-permissions/iam_11_0013.html)
  and
  [RDS](https://support.huaweicloud.com/intl/en-us/usermanual-permissions/iam_11_0033.html)
  list no KMS action among the dependencies of these creates. So conditions
  on the KMS key itself, its tags included, do not apply to them.
- RDS lists no condition key for creating an instance, so a policy cannot
  restrict the key of a DB instance.
- `ecs:KmsKeyId` has one value for each key the server's disks use
  ([ECS's condition keys](https://support.huaweicloud.com/intl/en-us/api-ecs/ecs_06_0032.html)).
  In an Allow, use `ForAllValues`, or one matching disk is enough.
- A refused request creates nothing, not even a default key.

Huawei's pages do not settle the following, so these are WeiStack's choices:

- `evs:Encrypted` is `false` for a disk that is not encrypted. If a server's
  disks differ, an Allow must hold for both values, and a Deny fires on
  either.
- A disk encrypted without naming a key has the ID of the project's
  `evs/default` key. If that key does not exist yet, its ID is unknown: an
  Allow holds only if it would for any ID, and a Deny fires if it could for
  some ID. So a pattern such as `a*` refuses the request in both; `*`
  matches any ID; and a condition naming a key by its full ID treats the
  new key as a different one.
- A volume made from a snapshot has the encryption and key it inherits.
- A key that is missing, disabled or in another project is compared as the
  request names it. If the policy allows the request, the service then
  refuses the key with its own error.
- Classic policies (versions 1.0 and 1.1) do not see these keys.

### Denials

| Service | Status | Body |
| --- | --- | --- |
| VPC, ECS, EVS, IMS, RDS, EPS | 403 | `WeiStack.0403`, `Policy doesn't allow <action> to be performed.`, in the service's envelope |
| IAM (classic) | 403 | `IAM.0003`, `Policy doesn't allow <action> to be performed.` |
| IAM 5.0 | 403 | `PAP5.0001`, `access denied: ...` |
| STS | 403 | `STS5.1001`, `you are not authorized to perform this operation` |
| KMS | 403 | `KMS.0306`, `No access permissions.`, in KMS's envelope |
| OBS | 403 | `AccessDenied` (XML); in a batch delete, per refused key |

Huawei documents no permission error for the first group of services, so
WeiStack answers with its own code, `WeiStack.0403`, as it does
`WeiStack.0501` for what it does not implement.

Every JSON denial carries `encoded_authorization_message`, as Huawei's do.
STS's `POST /v5/decode-authorization-message` (which needs
`sts::decodeAuthorizationMessage`; the administrator has it) turns it into
the reason, in the fields of Huawei's example:

```json
{"context":{"user_profile":{"user_id":"...","user_name":"dev","domain_id":"..."},
 "action":"vpc:vpcs:create"},"failure":"implicit deny by identity-based policy"}
```

An explicit Deny says `explicit deny by identity-based policy` and names
the policy and statement (`Sid`). When a policy the decision evaluated
reads the request's tags (`g:RequestTag`, `g:TagKeys`), `context` also
has `request_tags`: the keys of the tags it saw, in lower case
(`{"keys":["team"],"tag_keys":["team"]}`), or
`{"none":"the request passed no tags"}`. Values are left out: a delete
or an overwrite is checked with the resource's stored value, which the
caller may not be allowed to read. A body that did not decode, such as
tags sent as a list where the API takes a map, passes no tags, so a
wrong tag format looks different from a missing permission. At most 50
keys of 256 bytes are shown, in sorted order (`truncated` says more
were passed). This field is WeiStack's own; Huawei's example has no
such field. The emulator's log also records every
denial at the `info` level, with the action, resources, user and reason.

### Approvals

A call that policy allows and an [approval rule](approvals.md) names
needs a person's approval too. Until it has one, it is refused with 403
and one of these codes, in the service's envelope:

| Code | Meaning | What to do |
| --- | --- | --- |
| `WeiStack.0901` | The call now waits for a person; the message has the approval's ID | Tell the person the ID, and send exactly the same request again once it is approved |
| `WeiStack.0902` | The same call is waiting already | The same |
| `WeiStack.0903` | A person denied it | Do not send it again; ask the person |
| `WeiStack.0904` | It cannot be approved here, and nothing waits; the message says why | Ask the administrator |
| `WeiStack.0905` | Too many calls are waiting, of this caller or on this server | Wait until a person has answered some |

`WeiStack.0904` has one of these reasons: approvals are off
(`-approvals=deny`) or not available now, such as when the rules cannot
be read, or arrived after the request; the request is too large to show,
cannot be shown, or is a pre-signed URL; it names a resource that does not
exist, or acts on too many; or WeiStack cannot tell exactly which
resources it acts on, as when it takes others along. A rule of the `high`
tier needs a [passkey](approvals.md#approve-with-a-passkey): without one on
the server, that is the reason.

The administrator's own calls need no approval, unless a session policy
limits them. A rule that arrives while a request is still being sent
applies to that request too.

## Not covered

- **Resource policies.** OBS bucket policies and ACLs are not evaluated,
  and requests without credentials are refused, even to buckets whose ACL
  would allow them.
- **Most service-specific condition keys** (such as `ecs:FlavorId` or
  `obs:prefix`) are absent from requests. Those supplied are the
  [encryption keys of disks](#encryption-keys-of-disks) and Config's
  ([Config](services/rms.md)).
- **Some resources named in request bodies.** Operations are checked on
  the resources their path names, and those that take tag condition keys
  (see "Tag conditions"), act on key pairs, change or delete CTS's
  trackers and notifications, or attach a policy are
  checked on the ones their body or query names too. An IAM 5.0 user, group,
  policy or agency being created is checked on its name
  (`iam::<account-id>:user:<name>`), and a user or group being renamed on
  both names. Any other resource being created, and any other one only
  the body names, is checked as all of its type: a statement limited to
  named resources neither allows nor denies it.
- **Named users and groups in the classic IAM API.** Huawei's table gives
  the classic actions, such as `iam:users:create`, no resource, so a
  statement limited to `user:prod-*` does not apply to them. To keep
  someone from such names, deny the classic actions as well as limiting
  the IAM 5.0 ones.
- **Agency tokens** (`POST /v3/auth/tokens` with `assume_role`) and
  federation (`AssumeAgencyWithSAML`, `AssumeAgencyWithOIDC`) are not
  emulated.
- **The admin API** (`/_weistack/*`) answers only the administrator
  under `-iam=enforce`: a request signed with the administrator's keys,
  or temporary credentials of theirs without session policies. Temporary
  ones cannot add an account, take a backup, dump the stored state or
  resume an agent (403 `WeiStack.0403`), since the result would outlive
  them. Others
  get `APIGW.0305` without credentials, `APIGW.0301` with a bad
  signature, and 403 `WeiStack.0403` for any other caller, IAM users and
  other accounts' root users included. `/_weistack/health`,
  `/_weistack/ca`, `/_weistack/lan-ca` and `/_weistack/operations` stay open, since clients
  need them first, and `/_weistack/permissions` answers any signed
  caller about its own policies. From a
  script, `weistack admin` signs the request for you, with the flags the
  server was started with:

  ```bash
  weistack admin GET services
  weistack admin POST faults '{"type": "request", "service": "vpc", "status": 429}'
  weistack admin POST reset
  ```

  On Windows PowerShell:

  ```powershell
  weistack admin GET services
  # Escape inner quotes for Windows PowerShell 5.1 when passing JSON to a native command.
  weistack admin POST faults '{\"type\": \"request\", \"service\": \"vpc\", \"status\": 429}'
  weistack admin POST reset
  ```

  In accept mode the admin API needs no credentials, as before. In both
  modes it refuses requests that a browser sends from a page on another
  site, and a WeiStack bound to loopback answers only `localhost`, IP
  addresses, the proxy domains and `-allowed-hosts`, so web pages cannot
  reach it by DNS rebinding.
- **Other algorithms.** The SDKs' opt-in algorithms (`V11-HMAC-SHA256`,
  `SDK-HMAC-SM3`, ECDSA and SM2) are refused as signatures that do not
  match. In uploads signed with trailing headers
  (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`), the request's signature
  is checked but its chunks' are not.
