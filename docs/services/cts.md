# CTS coverage

Endpoint: `cts.{region}.myhuaweicloud.com`, or the `/cts` path prefix.

CTS (Cloud Trace Service) is a view of WeiStack's [audit log](../audit.md):
every request to an emulated service and every change WeiStack makes on its
own (a server finishing its build, a volume its extension) is a trace, in
Huawei's shapes, so the SDKs, KooCLI and Terraform's `huaweicloud_cts_traces`
data source read it unchanged. CTS only reads the log: nothing it serves can
change or delete a record.

Legend: **Yes** implemented, **No** returns `501 WeiStack.0501`.

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| ListTraces | `GET /v3/{project_id}/traces` | Yes | Management traces (`trace_type=system`); data traces need a data tracker, below |
| ShowConfiguration | `GET /v3/{project_id}/configuration` | Yes | Needs no permission, as documented |
| UpdateConfiguration | `PUT /v3/{project_id}/configuration` | Yes | Answers 204; needs no permission, as documented |
| ListOperations | `GET /v3/{project_id}/operations` | Yes | The trace names WeiStack records, by service and resource type |
| ListUserResources | `GET /v3/{project_id}/user-resources` | Yes | The users whose traces the list shows, over the last 30 days |
| ListTraceResources | `GET /v3/{domain_id}/resources` | Yes | CTS's own resource types: `trace`, `notification`, `tracker` |
| CreateTracker | `POST /v3/{project_id}/tracker` | Yes | Answers 201 with the tracker |
| UpdateTracker | `PUT /v3/{project_id}/tracker` | Yes | Changes only the fields sent; answers 200 with no body |
| ListTrackers | `GET /v3/{project_id}/trackers` | Yes | `tracker_name` and `tracker_type` are exact filters |
| DeleteTracker | `DELETE /v3/{project_id}/trackers` | Yes | `tracker_type` defaults to `data`; with no name, every data tracker |
| ListQuotas | `GET /v3/{project_id}/quotas` | Yes | `data_tracker` (`cts.data_tracker`) and `system_tracker` (1) |
| CheckObsBuckets | `POST /v3/{domain_id}/checkbucket` | Yes | Answers for each bucket from WeiStack's OBS |
| CreateNotification | `POST /v3/{project_id}/notifications` | Yes | Stored, enabled; nothing is sent (no SMN yet) |
| UpdateNotification | `PUT /v3/{project_id}/notifications` | Yes | Replaces the notification |
| DeleteNotification | `DELETE /v3/{project_id}/notifications` | Yes | `notification_id` is a comma list; unknown IDs are skipped |
| ListNotifications | `GET /v3/{project_id}/notifications/{notification_type}` | Yes | `smn` or `fun`; a notification with no topic is under `smn` |
| BatchCreateResourceTags | `POST /v3/{project_id}/cts-tracker/{resource_id}/tags/create` | Yes | Answers 200 with no body |
| BatchDeleteResourceTags | `DELETE /v3/{project_id}/cts-tracker/{resource_id}/tags/delete` | Yes | By key, or by key and value |
| AddResourceTag | `POST /v3/{project_id}/cts-tracker/{resource_id}/tags` | Yes | |
| DeleteResourceTag | `DELETE /v3/{project_id}/cts-tracker/{resource_id}/tags/{key}` | Yes | |
| ListResourcesTag | `GET /v3/{project_id}/cts-tracker/{resource_id}/tags` | Yes | |
| ListProjectsTag | `GET /v3/{project_id}/cts-tracker/tags` | Yes | By key; `marker` is the last key of the previous page |
| ListFilterResources | `POST /v3/{project_id}/cts-tracker/resource-instances/filter` | Yes | `limit` and `offset` from the query or the body |
| ListCountResources | `POST /v3/{project_id}/cts-tracker/resource-instances/count` | Yes | |

## The trace list

- **Newest first.** `limit` is 1 to 200 (default 10). `meta_data.count` is
  the page's count, and `meta_data.marker` (the last trace's ID) is given
  only when more traces match: pass it as `next` for the next page.
- **Time range.** `from` and `to` are UTC milliseconds, both exclusive.
  Without `from`, the range starts an hour before `to` (or now). CTS reaches
  back 7 days: an older `from` is moved up to 7 days ago, not refused.
- **Filters** (`service_type`, `user`, `resource_id`, `resource_name`,
  `resource_type`, `trace_name`, `trace_rating`, `access_key_id`) are exact
  and case-sensitive. `user` matches the user object's `name` (an agency
  session's is `<account>/<agency>`). `trace_id` ignores the other filters,
  and one that names no trace returns an empty list. Every resource is in
  the default enterprise project, so `enterprise_project_id=0` matches all
  and any other value nothing.
- **Trace IDs** are UUIDs derived from the event's place in the log and the
  data directory's vault key: the same on every read.
- **Errors**: any malformed parameter is `400 CTS.0003`, the only code Huawei
  documents for it; a denial under `-iam=enforce` is `403 CTS.0013`.

What a trace holds:

| Field | From |
| --- | --- |
| `trace_type` | `ApiCall` for a request, `SystemAction` for a change WeiStack made itself |
| `trace_name`, `resource_type` | The trace catalogue: Huawei's names, or a derived one where Huawei lists none |
| `service_type` | `ECS`, `VPC`, ... (`IAM` for STS, `DEW` for KMS, CSMS and KPS) |
| `resource_id`, `resource_name` | The resource the request acted on, when known |
| `request`, `response` | The JSON bodies, with every secret replaced by `HIDDEN_DUE_TO_SECURITY_REASONS`; never a query string, header or non-JSON body. When a request body was not kept, `request` is a string that says why |
| `code` | The HTTP status, as a string |
| `location_info` | The error code of a failed request (`VPC.0101`) |
| `api_version` | The path's version segment (`v3`) |
| `user` | Who acted (none for a `SystemAction`): `User` for users, the root user and WeiStack's administrator (`principal_is_root_user` `"true"` for the last two), `AssumedAgency` for agency sessions |
| `source_ip`, `request_id`, `operation_id`, `read_only`, `time`, `record_time` | The request's |

A `SystemAction`'s `request_id` is the ID of the request the change follows
from, so a server's build leads back to who created it.

### What is shown

- **Reads.** Query traces (`read_only: true`) are recorded always, and shown
  only when the configuration's `is_support_read_only` is true, or the
  service is in `support_read_only_services`, as on Huawei.
- **Global services.** IAM's, STS's and EPS's traces are shown in the central
  region, `ap-southeast-1`, and in another region only when its
  configuration sets `is_sync_global_trace`.
- **Tenants.** A project sees its own region and project's traces, plus
  those of its account that name no project (OBS).
- **Data traces.** OBS object reads and writes are never in the management
  list. `trace_type=data` shows them for data trackers: see below.
- **Not shown at all**: the admin API (`/_weistack/*`), WeiStack's own log
  events (start, pruning, restore), and requests with no trace name. `GET
  /_weistack/audit` and `weistack audit tail` show everything.

The `system` tracker exists from the start, enabled: traces are shown with no
setup. While it is disabled or deleted, new traces are hidden (below).

## Configuration

`GET` answers `is_sync_global_trace`, `is_support_read_only` and
`support_read_only_services`, by default `false`, `false` and `[]`. `PUT`
requires both flags (`400 CTS.0003` otherwise), keeps the service list
whatever `is_support_read_only` is (Terraform reads it back), and answers
`204`. Each region and project has its own.

## Trackers

A project has one management tracker, `system`, and up to
`cts.data_tracker` data trackers (100 by default, as on Huawei; see
[quotas](../quotas.md)).

- **The system tracker exists from the start**, enabled, as if CTS had
  been switched on. It is stored the first time the project's trackers
  are listed, or changed by a call that succeeds, with an ID and creation
  time that then stay the same. Terraform's `huaweicloud_cts_tracker` finds
  it and updates it. It can be disabled, and deleted
  (`tracker_type=system`); creating it again gives a new one.
- **What a tracker shows.** A trace is shown only if the system tracker
  was enabled when its request arrived or when it was recorded: traces of
  requests made while it was disabled or deleted are not shown, and the
  tracker's own `updateTracker` and `deleteTracker` show either side of
  the change. Traces recorded before a deletion stay visible. This hides
  traces from CTS only: WeiStack's own log keeps every event, and `GET
  /_weistack/audit` and `weistack audit tail` show them.
- **Data trackers** follow one OBS bucket's object reads (`READ`), writes
  (`WRITE`) or both. `trace_type=data` with `tracker_name` shows the
  bucket's object events of the operations the tracker followed, recorded
  while it was enabled; without `tracker_name`, those of every data
  tracker of the project. A deleted data tracker shows nothing. The
  management filters (`service_type`, `user`, ...) do not apply to data
  traces; the time range and paging do. The bucket must exist in
  WeiStack's OBS and be the account's (`400 CTS.0211`), cannot change
  (`CTS.0212`), and one bucket's reads or writes can be followed by one
  tracker only (`CTS.0209`).
- **Updates** change only the fields sent, so a status-only `PUT` keeps
  the rest; `obs_info`, `management_event_selector` and `data_bucket`, when
  sent, replace the stored ones. Unknown fields are ignored (Terraform's
  data tracker update sends `aegncy_name`).
- **Transfer.** `obs_info`, `is_lts_enabled`, `kms_id`,
  `is_support_trace_files_encryption` and `is_support_validate` are
  checked and stored as documented, but **no trace file, digest file or
  LTS stream is written** in this release. `bucket_name: ""` turns
  transfer off. `is_obs_created` creates the bucket in WeiStack's OBS, as
  the caller (`CTS.0215` if it exists). A transfer bucket that does not
  exist is accepted, and the tracker then shows `status: error`, `detail:
  noBucket`, as Huawei does when the bucket is deleted. `compress_type` is
  echoed only when it was sent. With LTS on, `group_id` and `stream_id`
  are stable IDs, `log_group_name` is `CTS` and `log_topic_name` is
  `system-trace` or the data tracker's name. A `kms_id` is checked with
  WeiStack's KMS (`CTS.0222`).
- **Errors** are Huawei's documented `CTS.0200` to `CTS.0231`, and
  `CTS.0003` for anything else malformed. Deleting or updating a missing
  tracker is `404 CTS.0214`.

## Key event notifications

Notifications are stored, listed, updated and deleted as documented, but
**nothing is sent**: delivery waits for SMN, which WeiStack does not
emulate yet. `topic_id` may be empty (as Terraform sends without an SMN
topic), an SMN topic URN (`urn:smn:...`, listed under `smn`) or a
FunctionGraph URN (`urn:fss:...`, listed under `fun`). Names are 1 to 64
letters, digits and underscores; a project holds at most 100. Huawei
documents no error code for notifications, so a duplicate name, the limit,
an unknown `notification_id` on update and any malformed field are all
`400 CTS.0003`. Deleting IDs that do not exist succeeds (204). `filter` is
returned only when one was set, so an update without one removes it.

## Tags

Trackers take up to 20 tags under the resource type `cts-tracker`, by
Huawei's tag rules (keys up to 128 characters, values up to 255, letters,
digits, spaces and `_.:=+-@`, values `/` too; keys starting `_sys_` are
refused). A malformed tag is `400 CTS.0003` and an unknown tracker `404
CTS.0214`. `ListFilterResources` matches tag keys (and values, when given)
exactly and `resource_name` as a substring.

## Permissions

Under `-iam=enforce`, updating or deleting a tracker or a notification is
checked on the ones the request changes, by ID:
`cts:<region>:<account-id>:tracker:<tracker-id>` for `cts:tracker:update` and
`cts:tracker:delete`, and
`cts:<region>:<account-id>:notification:<notification-id>` for
`cts:notification:update` and `cts:notification:delete`. A policy can so
protect one tracker, or let a user change only one:

```json
{"Version": "5.0", "Statement": [
  {"Effect": "Allow", "Action": ["cts:*:*"]},
  {"Effect": "Deny", "Action": ["cts:tracker:update", "cts:tracker:delete"],
   "Resource": ["cts:*:*:tracker:<tracker-id>"]}
]}
```

- `ListTrackers` and `ListNotifications` show the IDs.
- A delete of several (`DeleteTracker` without a name, or a list of
  `notification_id`) needs the permission on every one. If one is refused,
  nothing is deleted.
- A malformed request, or one for a tracker name that does not exist, needs
  the permission on every tracker (`tracker:*`); without it the answer is the
  denial, not the error. An unknown `notification_id` is checked as given.
- A system tracker that has not been stored yet has no ID, and is checked as
  `tracker:*`. List the trackers once to give it one.

Tagging is checked on the tracker its path names. Creating is checked without
a resource, as Huawei's action table has none for it.

## Inventory

Trackers (`cts.trackers`) and notifications (`cts.notifications`) are in
the inventory. The system tracker appears once it is stored.
