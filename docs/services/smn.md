# SMN coverage

Endpoint: `smn.{region}.myhuaweicloud.com`, or the `/smn` path prefix.
SMN (Simple Message Notification) serves topic, attribute, tag, and message
template operations under `/v2/{project_id}`.

Legend: **Yes** implemented, **No** returns `501 WeiStack.0501`.

## Topics

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| CreateTopic | `POST /v2/{project_id}/notifications/topics` | Yes | `201 Created`; idempotent (`200 OK` with existing `topic_urn` if the name exists); `display_name` optional |
| ListTopics | `GET /v2/{project_id}/notifications/topics` | Yes | Newest first; `offset`, `limit` (1 to 100, default 100), `enterprise_project_id`, `name`, `fuzzy_name`, `topic_id`, `fuzzy_display_name` |
| ListTopicDetails | `GET /v2/{project_id}/notifications/topics/{topic_urn}` | Yes | `400 SMN.0005` for malformed URN; `404 SMN.0006` when missing |
| UpdateTopic | `PUT /v2/{project_id}/notifications/topics/{topic_urn}` | Yes | Updates `display_name`; `{}` or omitted `display_name` clears it |
| DeleteTopic | `DELETE /v2/{project_id}/notifications/topics/{topic_urn}` | Yes | `200 OK`; immediate, also removes topic tags |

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

## Message templates

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| CreateMessageTemplate | `POST /v2/{project_id}/notifications/message_template` | Yes | `201 Created`; unique per `(message_template_name, protocol)`; extracts `{placeholder}` names |
| ListMessageTemplates | `GET /v2/{project_id}/notifications/message_template` | Yes | Oldest first; `offset`, `limit` (1 to 100, default 100), `message_template_name`, `protocol` |
| ListMessageTemplateDetails | `GET /v2/{project_id}/notifications/message_template/{message_template_id}` | Yes | Includes template `content` and `tag_names` |
| UpdateMessageTemplate | `PUT /v2/{project_id}/notifications/message_template/{message_template_id}` | Yes | Replaces `content` and recomputes `tag_names` |
| DeleteMessageTemplate | `DELETE /v2/{project_id}/notifications/message_template/{message_template_id}` | Yes | `200 OK` |

## Not emulated

The following SMN features are not emulated and return `501 WeiStack.0501`:

- **Subscriptions and message publishing / delivery:** adding, listing,
  updating, confirming, and cancelling subscriptions; publishing messages;
  signing certificates; HTTP/HTTPS, SMS, and email delivery.
- **Topic extensions:** logtanks (`logtanks`), KMS keys on topics (`kms`),
  notify policies (`notify_policy`), and filter policies.
- **Mobile push and users:** applications (`applications`), platform
  endpoints, and subscription users (`subscription_users`).
- **Tag search:** `ListResourceInstances` (`resource_instances/action`).

## Behaviour and differences from Huawei Cloud

- **Idempotent topic creation.** Calling `CreateTopic` with a name that
  already exists in the project returns `200 OK` with the existing
  `topic_urn` without modifying the topic (`201 Created` when newly created).
- **Topic fields and updates.** Topic names match
  `^[A-Za-z0-9][A-Za-z0-9_-]{0,254}$` (1 to 255 characters). `display_name`
  is optional on create (defaults to `""`, up to 192 bytes); sending `{}` or
  omitting `display_name` in `UpdateTopic` clears it. `enterprise_project_id`
  defaults to `"0"`, and `push_policy` is always `0`. `DeleteTopic` is
  immediate (`200 OK`) and removes the topic and its tags.
- **Paging.** `ListTopics` (newest first) and `ListMessageTemplates` (oldest
  first) take `offset` (default `0`, must be `>= 0`) and `limit` (`1` to
  `100`, default `100`). An `offset` past the end of the results returns an
  empty array rather than an error, and the count field reports the total
  matching records before paging.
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
- **Per-project quotas.** All topic and template quotas are counted per
  project, matching WeiStack's per-project quota model.
- **IAM condition keys.** SMN condition keys (`smn:Protocol`, `smn:Endpoint`,
  `smn:TargetOrgPath`, and similar keys) are not supplied to the policy
  engine and are never evaluated.

## Quotas

SMN exposes no quota API; keys are WeiStack's and are configurable with
`-quotas` (see [Quotas](../quotas.md)).

| Key | Default | Scope | Error | Notes |
| --- | --- | --- | --- | --- |
| `smn.topic` | 3000 | Per project | `403 SMN.0004` | Enforced on `CreateTopic` |
| `smn.subscription` | 10000 | Per topic | `403 SMN.0007` | Registered for `-quotas`; subscriptions are not yet emulated |
| `smn.message_template` | 100 | Per project | `400 SMN.0044` | Enforced on `CreateMessageTemplate` |

## Errors

SMN renders errors in its documented envelope:
`{"request_id": "...", "code": "...", "message": "..."}` (with
`encoded_authorization_message` added on IAM denials).

| Code | HTTP | When |
| --- | --- | --- |
| `SMN.0001` | 403 | Permission denied under `-iam=enforce`, with `encoded_authorization_message` |
| `SMN.0002` | 400 | Invalid topic name |
| `SMN.0003` | 400 | Invalid `display_name` or `fuzzy_display_name` |
| `SMN.0004` | 403 | Project topic quota (`smn.topic`) exceeded |
| `SMN.0005` | 400 | Malformed `{topic_urn}` |
| `SMN.0006` | 404 | Topic does not exist (or URN belongs to another region or project) |
| `SMN.0011` | 400 | Invalid message template protocol |
| `SMN.0015` | 400 | Invalid `offset` or `limit` |
| `SMN.0018` | 500 | Service internal error |
| `SMN.0024` | 400 | Invalid or empty message template `content` |
| `SMN.0025` | 400 | Message template with the same name and protocol already exists |
| `SMN.0027` | 404 | Message template does not exist |
| `SMN.0031` | 400 | Malformed `message_template_id` (not 32 lowercase hex characters) |
| `SMN.0032` | 400 | Invalid `message_template_name` |
| `SMN.0038` | 400 | Invalid tag key/value, empty tag list, invalid batch action, or duplicate key in one request |
| `SMN.0044` | 400 | Project message template quota (`smn.message_template`) exceeded |
| `SMN.0046` | 400 | Invalid topic attribute name (only `access_policy` and `introduction` are accepted) |
| `SMN.0047` | 403 | Topic attribute `value` exceeds the maximum length |
| `SMN.0048` | 400 | Non-empty `access_policy` is not a valid JSON object |
| `SMN.0075` | 403 | Topic tag limit (10 per topic) exceeded |
| `WeiStack.0400` | 400 | Unreadable JSON request body or invalid `enterprise_project_id` |
| `WeiStack.0404` | 404 | Tag key does not exist on `DeleteResourceTag` |
| `WeiStack.0501` | 501 | Unsupported tag `resource_type` (anything other than `smn_topic`) or unimplemented operation |

Where Huawei documents no SMN error code for a condition (unreadable JSON
body, invalid `enterprise_project_id`, missing tag key on single delete, or
unimplemented paths and resource types), WeiStack returns `WeiStack.0400`,
`WeiStack.0404`, or `WeiStack.0501` as listed above.

## Permissions

Under `-iam=enforce`, each operation checks Huawei's IAM 5.0 action and its
classic alias, returning `403 SMN.0001` with `encoded_authorization_message`
on denial:

- **Topics and attributes** (`topic` resource URN
  `smn:<region>:<account-id>:topic:<topic-id>`, looked up from `{topic_urn}`,
  or `*` for create and list): `smn:topic:create`, `smn:topic:listTopic`
  (alias `smn:topic:list`), `smn:topic:get` (alias `smn:topic:list`),
  `smn:topic:updateTopic` (alias `smn:topic:update`), `smn:topic:delete`,
  `smn:topic:listAttributes` (alias `smn:topic:list`),
  `smn:topic:updateAttribute` (alias `smn:topic:update`), and
  `smn:topic:deleteAttribute` (alias `smn:topic:update`).
- **Topic tags** (`topic` resource resolved from `{resource_id}` and
  `X-SMN-RESOURCEID-TYPE`, or `*` for `ListProjectTags`): `smn:tag:create`,
  `smn:tag:delete` (alias `smn:tag:update`), `smn:tag:batchModify` (alias
  `smn:tag:update`), and `smn:tag:list`.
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
  `listTopicDetails`, `updateTopic`, `deleteTopic`.
- **Topic attributes** (`resource_type: topic`): `listTopicAttributes`,
  `updateTopicAttribute`, `deleteTopicAttributeByName`,
  `deleteTopicAttributes`.
- **Topic tags** (`resource_type: tag`): `createTag`, `deleteTag`,
  `listResourceTags`, `batchCreateTag`, `batchDeleteTag`, `listProjectTags`.
  Batch tag requests record `batchCreateTag` or `batchDeleteTag` according to
  the request body's `action`.
- **Message templates** (`resource_type: message_template`):
  `createMessageTemplate`, `listMessageTemplates`,
  `listMessageTemplateDetails`, `updateMessageTemplate`,
  `deleteMessageTemplate`.

`resource_id` is the topic URN for topic, attribute, and tag operations (or
the `message_template_id` for message template operations), and
`resource_name` is the topic name (or template name), including when a
request is refused.

## Inventory

SMN reports topics in the [inventory](../inventory.md) as `smn.topics` with
their `topic_id`, name, region, project, enterprise project ID, timestamps,
`Succeeded` state, and tags. Topic attributes (`access_policy`,
`introduction`) and message templates are not reported.
