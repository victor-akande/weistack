# SMN coverage

Endpoint: `smn.{region}.myhuaweicloud.com`, or the `/smn` path prefix.
SMN (Simple Message Notification) serves topic, attribute, tag, subscription,
message template, and publishing operations under `/v2/{project_id}`, plus
the public subscription confirmation and unsubscribe links under
`/rest/v2/notifications/subscription/` and signing certificate downloads
under `/smn/{certificate_id}` and
`/v2/notifications/certifications/download/{certificate_id}`.

Legend: **Yes** implemented, **No** returns `501 WeiStack.0501`.

## Topics

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| CreateTopic | `POST /v2/{project_id}/notifications/topics` | Yes | `201 Created`; idempotent (`200 OK` with existing `topic_urn` if the name exists); `display_name` optional |
| ListTopics | `GET /v2/{project_id}/notifications/topics` | Yes | Newest first; `offset`, `limit` (1 to 100, default 100), `enterprise_project_id`, `name`, `fuzzy_name`, `topic_id`, `fuzzy_display_name` |
| ListTopicDetails | `GET /v2/{project_id}/notifications/topics/{topic_urn}` | Yes | `400 SMN.0005` for malformed URN; `404 SMN.0006` when missing |
| UpdateTopic | `PUT /v2/{project_id}/notifications/topics/{topic_urn}` | Yes | Updates `display_name`; `{}` or omitted `display_name` clears it |
| DeleteTopic | `DELETE /v2/{project_id}/notifications/topics/{topic_urn}` | Yes | `200 OK`; immediate, also removes topic tags and subscriptions |

## Topic attributes

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| ListTopicAttributes | `GET /v2/{project_id}/notifications/topics/{topic_urn}/attributes` | Yes | Optional `?name=access_policy` or `?name=introduction`; unset attributes return `""` |
| UpdateTopicAttribute | `PUT /v2/{project_id}/notifications/topics/{topic_urn}/attributes/{name}` | Yes | `access_policy` (valid JSON object, up to 30 KB) and `introduction` (up to 120 bytes); `""` unsets |
| DeleteTopicAttributeByName | `DELETE /v2/{project_id}/notifications/topics/{topic_urn}/attributes/{name}` | Yes | `200 OK`, including when already unset |
| DeleteTopicAttributes | `DELETE /v2/{project_id}/notifications/topics/{topic_urn}/attributes` | Yes | Clears both `access_policy` and `introduction` |

## Topic tags

Tag paths sit directly under `/v2/{project_id}` (without `/notifications`).
`{resource_type}` must be `smn_topic`; any other resource type returns
`501 WeiStack.0501`.

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| CreateResourceTag | `POST /v2/{project_id}/{resource_type}/{resource_id}/tags` | Yes | `204 No Content`; up to 10 tags per topic |
| DeleteResourceTag | `DELETE /v2/{project_id}/{resource_type}/{resource_id}/tags/{key}` | Yes | `204 No Content`; `404 WeiStack.0404` if the key does not exist |
| ListResourceTags | `GET /v2/{project_id}/{resource_type}/{resource_id}/tags` | Yes | Returns `{"tags": [...]}` with no `request_id` |
| BatchCreateOrDeleteResourceTags | `POST /v2/{project_id}/{resource_type}/{resource_id}/tags/action` | Yes | `204 No Content`; `action` `create` or `delete` |
| ListProjectTags | `GET /v2/{project_id}/{resource_type}/tags` | Yes | Distinct sorted keys and values across the project's topics |
| ListResourceInstances | `POST /v2/{project_id}/{resource_type}/resource_instances/action` | No | |

## Subscriptions

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| AddSubscription | `POST /v2/{project_id}/notifications/topics/{topic_urn}/subscriptions` | Yes | `201 Created`; idempotent (`200 OK` with existing `subscription_urn` if `(topic, protocol, endpoint)` exists); batch `subscriptions` array returns `501 WeiStack.0501` |
| ListSubscriptions | `GET /v2/{project_id}/notifications/subscriptions` | Yes | Oldest first; `offset`, `limit` (1 to 100, default 100), `protocol`, `status` (0 to 4), `endpoint`, `fuzzy_remark` |
| ListSubscriptionsByTopic | `GET /v2/{project_id}/notifications/topics/{topic_urn}/subscriptions` | Yes | Oldest first; `offset`, `limit` (1 to 100, default 100), `fuzzy_remark`; `404 SMN.0006` when the topic is missing |
| UpdateSubscription | `PUT /v2/{project_id}/notifications/topics/{topic_urn}/subscriptions/{subscription_urn}` | Yes | Updates `remark` (optional); `verification_code` accepted and ignored |
| CancelSubscription | `DELETE /v2/{project_id}/notifications/subscriptions/{subscription_urn}` | Yes | `200 OK`; deletes the subscription immediately and sends no message |
| DeleteSubscriptionsByTopic | `DELETE /v2/{project_id}/notifications/topics/{topic_urn}/subscriptions/{subscription_urn}` | Yes | `200 OK`; deletes the subscription under the topic and sends no message |

## Public subscription links

These routes are not under a project and require no credentials, even under
`-iam=enforce` and `-lan`.

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| ConfirmSubscription | `GET /rest/v2/notifications/subscription/confirm` | Yes | Public; query `token` and `topic_urn` (optional `endpoint`); sets status `1` and clears the token |
| UnsubscribeSubscription | `GET /rest/v2/notifications/subscription/unsubscribe` | Yes | Public; query `subscription_urn`; sets status `3` (cancelled), keeps the record, and issues a fresh confirmation token for `http`/`https` |

## Message templates

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| CreateMessageTemplate | `POST /v2/{project_id}/notifications/message_template` | Yes | `201 Created`; unique per `(message_template_name, protocol)`; extracts `{placeholder}` names |
| ListMessageTemplates | `GET /v2/{project_id}/notifications/message_template` | Yes | Oldest first; `offset`, `limit` (1 to 100, default 100), `message_template_name`, `protocol` |
| ListMessageTemplateDetails | `GET /v2/{project_id}/notifications/message_template/{message_template_id}` | Yes | Includes template `content` and `tag_names` |
| UpdateMessageTemplate | `PUT /v2/{project_id}/notifications/message_template/{message_template_id}` | Yes | Replaces `content` and recomputes `tag_names` |
| DeleteMessageTemplate | `DELETE /v2/{project_id}/notifications/message_template/{message_template_id}` | Yes | `200 OK` |

## Publishing

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| PublishMessage | `POST /v2/{project_id}/notifications/topics/{topic_urn}/publish` | Yes | `200 OK` with `request_id` and `message_id`; supports `message_structure`, `message_template_name` (with `tags`), `message`, `subject`, `time_to_live`, `message_attributes` (`smn_protocol`), and `locale` (ignored); fans out to confirmed `http`/`https` subscriptions |

## Signing certificates

These routes are not under a project and require no credentials, even under
`-iam=enforce` and `-lan`.

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| DownloadHttpCert | `GET /smn/{certificate_id}` | Yes | Public; returns `200 OK` with the region's PEM certificate (`Content-Type: application/x-pem-file`); `404 WeiStack.0404` when unknown |
| DownloadHttpSignCert | `GET /v2/notifications/certifications/download/{certificate_id}` | Yes | Public; same PEM certificate response as `DownloadHttpCert`; `404 WeiStack.0404` when unknown |

## Not emulated

The following SMN features are not emulated and return `501 WeiStack.0501`:

- **Non-HTTP/HTTPS delivery:** SMS, email, FunctionStage/FunctionGraph,
  WeChat, DingTalk, Feishu, WeLink, and callnotify delivery.
- **Batch subscriptions:** calling `AddSubscription` with a `subscriptions`
  array.
- **Alternate subscription link routes:** `SubscribeTopic` and
  `UnsubscribeTopic` (`/v2/notifications/subscriptions/...`).
- **Topic extensions:** logtanks (`logtanks`), KMS keys on topics (`kms`),
  notify policies (`notify_policy`), and filter policies.
- **Mobile push and users:** applications (`applications`), platform
  endpoints, and subscription users (`subscription_users`).
- **Tag search:** `ListResourceInstances` (`resource_instances/action`).

## Behaviour and differences from Huawei Cloud

- **Private-by-default endpoint policy.** Huawei Cloud refuses private,
  loopback, and IPv6 local subscription endpoints with `403 SMN.0069` ("Not
  authorized to subscribe internal endpoints"). WeiStack inverts this on
  purpose: because it is a local emulator, by default it allows loopback and
  private addresses and refuses public addresses with `403 SMN.0069` unless
  `-smn-allow` matches the host. Link-local addresses, cloud metadata
  endpoints, IPv4-embedded IPv6 ranges, multicast, broadcast, reserved
  ranges, and WeiStack's own listen ports are always refused (see
  [Allowed endpoints](#allowed-endpoints)). On `AddSubscription`, IP
  literals are checked immediately; host names are accepted without DNS
  resolution.
- **API links instead of a console.** `subscribe_url`, `unsubscribe_url`, and
  `signing_cert_url` in delivered JSON payloads point at WeiStack's own
  main listener under the `/smn` path prefix (`http://<listener>/smn/...`,
  with `0.0.0.0` or `::` rewritten to `127.0.0.1`) rather than a Huawei
  Cloud console.
- **Self-signed signing certificate.** WeiStack generates one RSA-2048
  key pair and self-signed X.509 certificate (`SHA256WithRSA`, subject
  `CN=WeiStack SMN signing <region>, O=WeiStack`, valid 10 years, key usage
  digital signature) per region on first use, identified as
  `SMN_<region>_<uuid>.pem` and never rotated.
- **Retries and no failure queue.** `push_policy` is always `0`, and
  WeiStack does not keep failed messages in a failure queue after
  exhausting retries. Each delivery attempt uses a 5-second timeout and
  never follows HTTP redirects (`3xx` is a failed attempt). Non-2xx
  responses, timeouts, connection errors, and `smn.message.deliver`
  faults are retried up to 3 times with exponential backoff (1 s, 2 s,
  4 s — up to 4 attempts total) until `time_to_live` expires (default
  3,600 s, max 86,400 s), then dropped. Pending deliveries are capped at
  10,000; `PublishMessage` returns `429 SMN.00359` if the batch would
  exceed the queue.
- **Idempotent `AddSubscription`.** Calling `AddSubscription` with a
  `(topic, protocol, endpoint)` tuple that already exists returns `200 OK`
  with the existing `subscription_urn` (`201 Created` when newly created).
  If that subscription was cancelled (`status: 3`), re-adding it resets its
  status to `0` (unconfirmed) and issues a new confirmation token for `http`
  and `https`.
- **Non-HTTP/HTTPS protocols.** All twelve documented protocols (`email`,
  `sms`, `functionstage`, `functiongraph`, `http`, `https`, `callnotify`,
  `wechat`, `dingding`, `feishu`, `welink`, `dingTalkBot`) are accepted and
  stored at status `0`. For `http` and `https`, endpoints must be absolute
  URLs whose scheme matches the protocol, with a host, no userinfo, and at
  most 2,048 characters (`400 SMN.0012`). All other protocols accept any
  non-empty endpoint up to 2,048 characters, remain at status `0`, never
  receive a confirmation token, and are never delivered.
- **Subscription headers and sealed extensions.** `extension.header` accepts
  at most 10 pairs and 1,024 total characters; keys must use `[A-Za-z0-9-]`,
  start with a letter, have no leading, trailing, or doubled `-`, be unique
  case-insensitively, not start with `x-smn` (case-insensitive), and not
  name `host`, `content-length`, `content-type`, `transfer-encoding`, or
  `connection`; values must be printable ASCII (spaces allowed). Invalid
  headers return `400 SMN.0043`. Other `extension` fields (including
  `client_secret`, `sign_secret`, and `app_secret`) are vault-sealed at rest
  and are never returned by list operations (`ListSubscriptions` and
  `ListSubscriptionsByTopic` return `extension: {"verification_code_enabled": false}`
  and `filter_polices: []`).
- **`CancelSubscription` sends no message.** Deleting a subscription via
  `CancelSubscription` or `DeleteSubscriptionsByTopic` removes the record
  immediately (`200 OK`) and sends no message. Calling the public
  `UnsubscribeSubscription` link instead marks the subscription cancelled
  (`status: 3`), keeps the record, and issues a new confirmation token for
  `http`/`https` subscriptions.
- **Unsubscribe link access.** Anyone who knows a subscription URN can
  unsubscribe it via `UnsubscribeSubscription`, as on Huawei Cloud; URNs
  reach only the topic's owner and the subscriber. Confirmation tokens are
  64 random bytes (128 hex characters), stored only as a SHA-256 hash,
  valid for 48 hours, and single-use: confirming clears the token, so a
  reused, wrong, missing, or expired token returns `403` with
  `{"message": "Parameter: token is invalid."}`.
- **Idempotent topic creation.** Calling `CreateTopic` with a name that
  already exists in the project returns `200 OK` with the existing
  `topic_urn` without modifying the topic (`201 Created` when newly created).
- **Topic fields and updates.** Topic names match
  `^[A-Za-z0-9][A-Za-z0-9_-]{0,254}$` (1 to 255 characters). `display_name`
  is optional on create (defaults to `""`, up to 192 bytes); sending `{}` or
  omitting `display_name` in `UpdateTopic` clears it. `enterprise_project_id`
  defaults to `"0"`, and `push_policy` is always `0`. `DeleteTopic` is
  immediate (`200 OK`) and removes the topic, its tags, and its
  subscriptions.
- **Paging.** `ListTopics` (newest first), `ListSubscriptions` (oldest
  first), `ListSubscriptionsByTopic` (oldest first), and
  `ListMessageTemplates` (oldest first) take `offset` (default `0`, must be
  `>= 0`) and `limit` (`1` to `100`, default `100`). An `offset` past the
  end of the results returns an empty array rather than an error, and the
  count field reports the total matching records before paging.
- **Topic access policies are not evaluated.** `access_policy` must parse as
  a JSON object when non-empty (`400 SMN.0048`) and fit within 30 KB
  (`403 SMN.0047`), and is stored and returned verbatim (byte for byte).
  WeiStack never evaluates topic access policies at request time.
- **Unset attributes.** `ListTopicAttributes` always includes unset
  attributes as `""` (never omitted). Setting an attribute to `""` via
  `UpdateTopicAttribute` clears it. `DeleteTopicAttributeByName` returns
  `200 OK` even when the attribute is already unset (`SMN.0045` is not
  returned).
- **Tag lookup and limits.** On topic tag routes, `{resource_id}` is treated
  as the topic name when the header `X-SMN-RESOURCEID-TYPE: name`
  (case-insensitive) is present, and as the topic's `topic_id` otherwise. A
  topic holds at most 10 tags (`403 SMN.0075`), with keys of 1 to 128
  characters and values of 0 to 256 characters (`400 SMN.0038`). Batch
  `create` overwrites existing keys and rejects duplicate keys within one
  request (`400 SMN.0038`); batch `delete` ignores keys that are not present
  (`204 No Content`), whereas single `DeleteResourceTag` of a missing key
  returns `404 WeiStack.0404`.
- **Message templates.** Names match `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`
  (1 to 64 characters). Supported protocols are `default` (when omitted),
  `email`, `sms`, `functionstage`, `http`, and `https`. Templates are unique
  on `(message_template_name, protocol)`, so the same name may exist once per
  protocol. Content must be non-empty UTF-8 up to 256 KB. Distinct `{name}`
  placeholders matching `[A-Za-z0-9_-]+` are extracted into `tag_names` in
  order of first appearance and recomputed on `UpdateMessageTemplate`.
- **Quotas.** Topic and message template quotas are counted per project;
  subscription quotas are counted per topic.
- **IAM condition keys.** SMN condition keys (`smn:Protocol`, `smn:Endpoint`,
  `smn:TargetOrgPath`, and similar keys) are not supplied to the policy
  engine and are never evaluated.

## Allowed endpoints

By default, SMN HTTP and HTTPS subscriptions may target only loopback
(`127.0.0.0/8`, `::1`) and private (`10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, `fc00::/7`) addresses. Public addresses are refused with
`403 SMN.0069`.

Use `-smn-allow` (environment variable `WEISTACK_SMN_ALLOW`) to allow extra
hosts as comma-separated patterns. `*` matches a single DNS label and
`{region}` matches a region label. Patterns match the endpoint URL's host as
written (a host name or IPv4 literal; IPv6 literals cannot be written as
patterns). An invalid pattern stops WeiStack from starting.

```bash
weistack -smn-allow "hooks.example.com,*.webhooks.example.com,203.0.113.10"
WEISTACK_SMN_ALLOW="hooks.example.com,notify.{region}.example.com" weistack
```

On Windows PowerShell:

```powershell
weistack -smn-allow "hooks.example.com,*.webhooks.example.com,203.0.113.10"
$env:WEISTACK_SMN_ALLOW = "hooks.example.com,notify.{region}.example.com"
weistack
```

On Windows PowerShell:

```powershell
weistack -smn-allow "hooks.example.com,*.webhooks.example.com,203.0.113.10"
$env:WEISTACK_SMN_ALLOW = "hooks.example.com,notify.{region}.example.com"
weistack
```

The following addresses are **always refused**, even when `-smn-allow`
matches the host:

- **Unspecified addresses:** `0.0.0.0/8` (including `0.0.0.0`) and `::`
  (`::/128`).
- **Link-local and cloud metadata addresses:** `169.254.0.0/16` (including
  the cloud metadata address `169.254.169.254`), `fe80::/10`,
  `100.100.100.200`, `fd00:ec2::254`, and `168.63.129.16`.
- **Multicast addresses:** all IPv4 and IPv6 multicast ranges (including
  link-local multicast).
- **Broadcast and reserved IPv4 addresses:** `255.255.255.255` and
  `240.0.0.0/4`.
- **IPv4-embedded IPv6 ranges:** `::/96` (other than IPv6 loopback `::1`),
  `64:ff9b::/96`, `64:ff9b:1::/48`, and `2002::/16`. IPv4-mapped IPv6
  addresses (such as `::ffff:169.254.169.254`) are unmapped and evaluated
  against the IPv4 rules.
- **WeiStack's own listen ports:** any listener port WeiStack opened (the
  main port, IPv6 loopback, `-service-ports`, or `-lan-port`) on loopback,
  on the listener's bound address, or on any local interface address when
  bound to an unspecified address.

## Receiving and verifying a message

### Confirmation handshake

1. `AddSubscription` with `protocol: "http"` or `"https"` creates the
   subscription at `status: 0` (unconfirmed), generates a 64-byte random
   token (valid for 48 hours), and enqueues a `SubscriptionConfirmation`
   POST to the endpoint with `subscribe_url`.
2. The receiver performs an HTTP `GET` on `subscribe_url` (or calls
   `ConfirmSubscription` with `token` and `topic_urn`), which sets the
   subscription to `status: 1` (confirmed) and clears the token.
3. `PublishMessage` delivers `Notification` messages only to confirmed
   (`status: 1`) `http` and `https` subscriptions.
4. Performing a `GET` on `unsubscribe_url` (included in every
   `Notification`) sets `status: 3` (cancelled), issues a fresh token, and
   delivers an `UnsubscribeConfirmation` message whose `subscribe_url` can
   re-confirm the subscription.

### Headers and payloads

Every delivery POST sets `Content-Type: application/json; charset=UTF-8`,
`User-Agent: WeiStack-SMN`, `X-SMN-MESSAGE-TYPE`, `X-SMN-MESSAGE-ID`, and
`X-SMN-TOPIC-URN`. `Notification` deliveries also include any custom
headers configured in the subscription's `extension.header`.

- **`SubscriptionConfirmation` and `UnsubscribeConfirmation`:** JSON with
  `type`, `signature`, `topic_urn`, `message_id`, `signature_version`
  (`"v1"`), `message`, `subscribe_url`, `signing_cert_url`, and `timestamp`.
- **`Notification`:** JSON with `type`, `signature`, `subject` (omitted
  when empty), `topic_urn`, `message_id`, `signature_version` (`"v1"`),
  `message`, `unsubscribe_url`, `signing_cert_url`, and `timestamp`.

### String to sign and Go verifier

WeiStack signs messages using RSA PKCS#1 v1.5 with SHA-256 over a
canonical string built from fields in alphabetical order, each formatted as
`<name>\n<value>\n` (including a trailing `\n` after the final value):

- **`Notification`:** `message`, `message_id`, `subject` (only when
  non-empty), `timestamp`, `topic_urn`, `type`.
- **`SubscriptionConfirmation` and `UnsubscribeConfirmation`:** `message`,
  `message_id`, `subscribe_url`, `timestamp`, `topic_urn`, `type`.

`unsubscribe_url`, `signing_cert_url`, and `signature_version` are not
included in the string to sign.

```go
func verifySMNMessage(fields map[string]any, certPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errors.New("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("signing key is not RSA")
	}

	var keys []string
	switch fields["type"] {
	case "Notification":
		keys = []string{"message", "message_id", "subject", "timestamp", "topic_urn", "type"}
	case "SubscriptionConfirmation", "UnsubscribeConfirmation":
		keys = []string{"message", "message_id", "subscribe_url", "timestamp", "topic_urn", "type"}
	default:
		return fmt.Errorf("unsupported type %v", fields["type"])
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		v, ok := fields[k].(string)
		if !ok || (k == "subject" && v == "") {
			continue
		}
		b.WriteString(k)
		b.WriteByte('\n')
		b.WriteString(v)
		b.WriteByte('\n')
	}

	sigStr, _ := fields["signature"].(string)
	sig, err := base64.StdEncoding.DecodeString(sigStr)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(b.String()))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
}
```

## Quotas

SMN exposes no quota API; keys are WeiStack's and are configurable with
`-quotas` (see [Quotas](../quotas.md)).

| Key | Default | Scope | Error | Notes |
| --- | --- | --- | --- | --- |
| `smn.topic` | 3000 | Per project | `403 SMN.0004` | Enforced on `CreateTopic` |
| `smn.subscription` | 10000 | Per topic | `403 SMN.0007` | Enforced on `AddSubscription` |
| `smn.message_template` | 100 | Per project | `400 SMN.0044` | Enforced on `CreateMessageTemplate` |

## Errors

SMN renders errors on project-scoped routes in its documented envelope:
`{"request_id": "...", "code": "...", "message": "..."}` (with
`encoded_authorization_message` added on IAM denials).

The public subscription link routes (`ConfirmSubscription` and
`UnsubscribeSubscription`) use Huawei's link error envelope,
`{"message": "..."}`, without `request_id` or `code` in the response body;
the SMN error code is still recorded on the request's audit event.

| Code | HTTP | When |
| --- | --- | --- |
| `SMN.0001` | 403 | Permission denied under `-iam=enforce`, with `encoded_authorization_message` |
| `SMN.0002` | 400 | Invalid topic name |
| `SMN.0003` | 400 | Invalid `display_name` or `fuzzy_display_name` |
| `SMN.0004` | 403 | Project topic quota (`smn.topic`) exceeded |
| `SMN.0005` | 400 | Malformed `{topic_urn}` |
| `SMN.0006` | 404 | Topic does not exist (or URN belongs to another region or project) |
| `SMN.0007` | 403 | Topic subscription quota (`smn.subscription`) exceeded |
| `SMN.0008` | 403 | Invalid `subject` on `PublishMessage` (not valid UTF-8 or over 512 bytes) |
| `SMN.0009` | 403 | Missing or invalid `message` on `PublishMessage` (not valid UTF-8 or over 256 KB) |
| `SMN.0011` | 400 | Invalid subscription or message template protocol |
| `SMN.0012` | 400 | Invalid subscription `endpoint` |
| `SMN.0013` | 404 | Subscription does not exist (or URN does not belong to the region, project, or topic) |
| `SMN.0014` | 400 | Malformed `{subscription_urn}` |
| `SMN.0015` | 400 | Invalid `offset` or `limit` |
| `SMN.0017` | 400 | Invalid `remark` (not valid UTF-8) or invalid `fuzzy_remark` |
| `SMN.0018` | 500 | Service internal error |
| `SMN.0021` | 400 | Invalid `message_structure` on `PublishMessage` |
| `SMN.0022` | 403 | Missing, wrong, reused, or expired confirmation `token` (`{"message": "..."}` body on `ConfirmSubscription`) |
| `SMN.0024` | 400 | Invalid or empty message template `content` |
| `SMN.0025` | 400 | Message template with the same name and protocol already exists |
| `SMN.0027` | 404 | Message template does not exist |
| `SMN.0031` | 400 | Malformed `message_template_id` (not 32 lowercase hex characters) |
| `SMN.0032` | 400 | Invalid `message_template_name` |
| `SMN.0038` | 400 | Invalid tag key/value, empty tag list, invalid batch action, or duplicate key in one request |
| `SMN.0042` | 400 | Invalid `message_template_name` or template `tags` on `PublishMessage` |
| `SMN.0043` | 400 | Invalid subscription `extension.header` |
| `SMN.0044` | 400 | Project message template quota (`smn.message_template`) exceeded |
| `SMN.0046` | 400 | Invalid topic attribute name (only `access_policy` and `introduction` are accepted) |
| `SMN.0047` | 403 | Topic attribute `value` exceeds the maximum length |
| `SMN.0048` | 400 | Non-empty `access_policy` is not a valid JSON object |
| `SMN.0069` | 403 | Subscription endpoint refused (public address not in `-smn-allow`, always-refused range, or WeiStack listen port) |
| `SMN.0075` | 403 | Topic tag limit (10 per topic) exceeded |
| `SMN.0082` | 400 | Subscription `remark` exceeds 128 bytes |
| `SMN.00359` | 429 | Topic publishing exceeds the flow control limit (delivery queue full; 5-digit code) |
| `WeiStack.0400` | 400 | Unreadable JSON request body, invalid `enterprise_project_id`, invalid `status` filter on `ListSubscriptions`, or invalid `time_to_live` / `message_attributes` on `PublishMessage` |
| `WeiStack.0404` | 404 | Tag key does not exist on `DeleteResourceTag`, or unknown `certificate_id` on `DownloadHttpCert` / `DownloadHttpSignCert` |
| `WeiStack.0501` | 501 | Batch `AddSubscription` (`subscriptions` array), unsupported tag `resource_type` (anything other than `smn_topic`), or unimplemented operation |

Where Huawei documents no SMN error code for a condition (unreadable JSON
body, invalid `enterprise_project_id`, invalid `status` query parameter,
missing tag key on single delete, or unimplemented paths, batch forms, and
resource types), WeiStack returns `WeiStack.0400`, `WeiStack.0404`, or
`WeiStack.0501` as listed above.

## Permissions

Under `-iam=enforce`, each project-scoped operation checks Huawei's IAM 5.0
action and its classic alias, returning `403 SMN.0001` with
`encoded_authorization_message` on denial:

- **Topics and attributes** (`topic` resource URN
  `smn:<region>:<account-id>:topic:<topic-id>`, looked up from `{topic_urn}`,
  or `*` for create and list): `smn:topic:create`, `smn:topic:listTopic`
  (alias `smn:topic:list`), `smn:topic:get` (alias `smn:topic:list`),
  `smn:topic:updateTopic` (alias `smn:topic:update`), `smn:topic:delete`,
  `smn:topic:publish`, `smn:topic:listAttributes` (alias `smn:topic:list`),
  `smn:topic:updateAttribute` (alias `smn:topic:update`), and
  `smn:topic:deleteAttribute` (alias `smn:topic:update`).
- **Topic tags** (`topic` resource resolved from `{resource_id}` and
  `X-SMN-RESOURCEID-TYPE`, or `*` for `ListProjectTags`): `smn:tag:create`,
  `smn:tag:delete` (alias `smn:tag:update`), `smn:tag:batchModify` (alias
  `smn:tag:update`), and `smn:tag:list`.
- **Subscriptions** (`topic` resource resolved from `{topic_urn}` or
  `{subscription_urn}`, or `*` for `ListSubscriptions`):
  `smn:topic:subscribe` (alias `smn:topic:update`),
  `smn:topic:listSubscriptions` (alias `smn:topic:list`),
  `smn:topic:listSubscriptionsByTopic` (alias `smn:topic:list`),
  `smn:topic:updateSubscription` (alias `smn:topic:update`), and
  `smn:topic:deleteSubscription` (alias `smn:topic:update`).
- **Public subscription links and signing certificates:**
  `ConfirmSubscription`, `UnsubscribeSubscription`, `DownloadHttpCert`, and
  `DownloadHttpSignCert` require no credentials or IAM permissions, even
  under `-iam=enforce` and `-lan`.
- **Message templates** (`template` resource URN
  `smn:<region>:<account-id>:template:<message-template-id>`, or `*` for
  create and list): `smn:template:create`, `smn:template:listTemplates`
  (alias `smn:template:list`), `smn:template:get` (alias
  `smn:template:list`), `smn:template:update`, and `smn:template:delete`.

Unimplemented SMN actions from Huawei's IAM 5.0 catalogue (such as logtank,
KMS key, notify policy, application, and subscription user actions) are also
accepted in policy documents so existing policies validate cleanly. Condition
keys (`smn:Protocol`, `smn:Endpoint`, `smn:TargetOrgPath`, etc.) are not
evaluated.

`Tenant Administrator` and `Tenant Guest` include SMN. Three SMN system
roles and policies are provided:

- `SMN Administrator` (`smn_adm`): full SMN permissions plus read-only access
  to tenant services (`Tenant Guest`);
- `SMN FullAccess` (`smn_full`): `smn:*:*`;
- `SMN ReadOnlyAccess` (`smn_readonly`): read-only SMN permissions.

## Audit and CTS

Every SMN request is recorded in the [audit log](../audit.md) and exposed in
[CTS](cts.md) with service type `SMN`.

- **Topics** (`resource_type: topic`): `createTopic`, `listTopics`,
  `listTopicDetails`, `updateTopic`, `deleteTopic`, plus derived trace
  `publishMessage` (`PublishMessage`).
- **Topic attributes** (`resource_type: topic`): `listTopicAttributes`,
  `updateTopicAttribute`, `deleteTopicAttributeByName`,
  `deleteTopicAttributes`.
- **Topic tags** (`resource_type: tag`): `createTag`, `deleteTag`,
  `listResourceTags`, `batchCreateTag`, `batchDeleteTag`, `listProjectTags`.
  Batch tag requests record `batchCreateTag` or `batchDeleteTag` according to
  the request body's `action`.
- **Subscriptions** (`resource_type: subscription`): `subscribe`
  (`AddSubscription`), `listSubscriptions`, `listSubscriptionsByTopic`,
  `updateSubscriberRemark` (`UpdateSubscription`), `delsubscribe`
  (`CancelSubscription` and `DeleteSubscriptionsByTopic`), plus derived
  traces `confirmSubscription` (`ConfirmSubscription`) and
  `unsubscribeSubscription` (`UnsubscribeSubscription`).
- **Message templates** (`resource_type: message_template`):
  `createMessageTemplate`, `listMessageTemplates`,
  `listMessageTemplateDetails`, `updateMessageTemplate`,
  `deleteMessageTemplate`.
- **Signing certificates:** derived read-only traces `downloadHttpCert`
  (`DownloadHttpCert`) and `downloadHttpSignCert` (`DownloadHttpSignCert`).
- **Delivery attempts** (`kind: system`, `resource_type: subscription`):
  one derived `deliverMessage` (`op.operation: smn.message.deliver`) event
  per delivery attempt.

`resource_id` is the topic URN for topic, attribute, publish, and tag
operations, the subscription URN for subscription and delivery events
(falling back to the topic URN before a subscription URN is known), or the
`message_template_id` for message template operations. `resource_name` is
the topic name (or template name), including when a request is refused.

On `AddSubscription`, secret and bearer fields (`extension.client_secret`,
`extension.sign_secret`, `extension.app_secret`, and `extension.header`) are
stripped from audit and CTS records. When `AddSubscription` refuses an
endpoint (`403 SMN.0069`), the audit event records a `refused` decision with
`by: endpoint_guard` and a `detail` naming the guard rule (never the endpoint
URL).

Each `deliverMessage` system event holds the subscription URN
(`op.resource_id`), topic name (`op.resource_name`), HTTP status
(`result.status`), rating (`normal`, `warning`, or `incident`), latency
(`result.latency_ms`), `links.trace_id` and `links.origin` tying back to
the request that enqueued it, `decision` (`by: host_guard` or `by: fault`
when refused), and `decision.detail` formatted as
`<type> attempt <n> of <max> to <scheme>://<host>:<port>: <outcome>`.
Delivery events **never** record the URL path or query string (which may
carry confirmation tokens or secrets), request or response bodies, or
headers.

## Inventory

SMN reports topics in the [inventory](../inventory.md) as `smn.topics` with
their `topic_id`, name, region, project, enterprise project ID, timestamps,
`Succeeded` state, and tags. Topic attributes (`access_policy`,
`introduction`), subscriptions, and message templates are not reported.
