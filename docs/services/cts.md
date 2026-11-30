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
| Trackers, key event notifications, quotas, tags, CheckObsBuckets | `/v3/{project_id}/tracker`, `/trackers`, `/notifications`, `/quotas`, ... | No | |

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
| `request`, `response` | The JSON bodies, with every secret replaced by `HIDDEN_DUE_TO_SECURITY_REASONS`; never a query string, header or non-JSON body |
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
  list. `trace_type=data` shows a data tracker's; data trackers are not
  served yet, so it returns an empty list.
- **Not shown at all**: the admin API (`/_weistack/*`), WeiStack's own log
  events (start, pruning, restore), and requests with no trace name. `GET
  /_weistack/audit` and `weistack audit tail` show everything.

The `system` tracker exists from the start, enabled: traces are shown with no
setup.

## Configuration

`GET` answers `is_sync_global_trace`, `is_support_read_only` and
`support_read_only_services`, by default `false`, `false` and `[]`. `PUT`
requires both flags (`400 CTS.0003` otherwise), keeps the service list
whatever `is_support_read_only` is (Terraform reads it back), and answers
`204`. Each region and project has its own.
