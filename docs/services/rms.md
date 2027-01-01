# Config (RMS) coverage

Endpoint: `rms.myhuaweicloud.com` (the region-less host the SDKs use),
`rms.{region}.myhuaweicloud.com`, or the `/rms` path prefix. Every route is
under `/v1/resource-manager/domains/{domain_id}`, where `{domain_id}` is the
account's ID (`GET /_weistack/services` shows it).

Config shows an account's resources across services, how they relate, and
how they changed. Two families read different things:

- **`all-resources`** and `provider/{provider}/type/{type}/resources` read
  the resources as they are now, from the same inventory as
  `/_weistack/inventory` ([Inventory](../inventory.md)).
- **`tracked-resources`**, relationships and history read what the
  **resource recorder** recorded. An account has none until
  `PUT tracker-config` creates one, as on Huawei Cloud.

Legend: **Yes** implemented, **No** returns `501 WeiStack.0501`.

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| ListAllResources | `GET .../all-resources` | Yes | Filters `region_id`, `ep_id`, `type` (`provider.type`), `id`, `name`, `tags` (`key` or `key=value`, up to 5); `limit` 1 to 200 (default 100), `marker` |
| ShowResourceDetail | `GET .../all-resources/{resource_id}` | Yes | |
| CountAllResources | `GET .../all-resources/count` | Yes | `type`, `region_id`, `ep_id` and `project_id` take several values |
| ListAllTags | `GET .../all-resources/tags` | Yes | `key`; `limit`, `marker` |
| CollectAllResourcesSummary | `GET .../all-resources/summary` | Yes | Counts by provider, type and region |
| ListResources | `GET .../provider/{provider}/type/{type}/resources` | Yes | `region_id`, `ep_id`, `tag[key]=value`; `limit` (default 200), `marker` |
| ShowResourceById | `GET .../provider/{provider}/type/{type}/resources/{resource_id}` | Yes | |
| ListTrackedResources | `GET .../tracked-resources` | Yes | As ListAllResources, plus `resource_deleted` |
| ShowTrackedResourceDetail | `GET .../tracked-resources/{resource_id}` | Yes | A deleted resource too, with `state: Deleted` |
| CountTrackedResources | `GET .../tracked-resources/count` | Yes | |
| ListTrackedResourceTags | `GET .../tracked-resources/tags` | Yes | |
| CollectTrackedResourcesSummary | `GET .../tracked-resources/summary` | Yes | |
| ShowResourceRelations | `GET .../resources/{resource_id}/relations` | Yes | `direction` `in` or `out`; `limit` 1 to 1000, `marker`. The recorded relationships |
| ShowResourceRelationsDetail | `GET .../all-resources/{resource_id}/relations` | Yes | The same, from the resources as they are now |
| ShowResourceHistory | `GET .../resources/{resource_id}/history` | Yes | `earlier_time` and `later_time` in milliseconds, `chronological_order` `Forward` or `Reverse` (the default); `limit` (default 200), `marker` |
| ListProviders | `GET .../providers` | Yes | The types WeiStack records ([Inventory](../inventory.md)); `offset`, `limit`, `track` |
| ListRegions | `GET .../regions` | Yes | The emulator's region |
| CreateTrackerConfig | `PUT .../tracker-config` | Yes | Creates or replaces the recorder |
| ShowTrackerConfig | `GET .../tracker-config` | Yes | |
| DeleteTrackerConfig | `DELETE .../tracker-config` | Yes | |
| Advanced queries (ResourceQL), stored queries, schemas | `.../run-query`, `.../stored-queries`, `.../schemas` | No | |
| Rules, conformance packages, remediation, aggregators, organizations, tags on Config's own resources | | No | |

## Try it

With WeiStack running as in `docs/getting-started.md` (`-iam=accept`, so
these unsigned requests are accepted), this records a VPC's creation and
rename. Under `-iam=enforce`, send the same requests signed, as
`docs/clients.md` shows.

```bash
W=http://localhost:8780
read PROJECT ACCOUNT < <(curl -s $W/_weistack/services | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["project_id"], d["account_id"])')

# 1. A bucket for snapshots and change files
curl -s -X PUT $W/obs/my-config-archive

# 2. The agency Config uses to write to it
curl -s -X POST $W/iam/v3.0/OS-AGENCY/agencies -H 'Content-Type: application/json' \
  -d '{"agency": {"name": "rms_tracker_agency", "domain_id": "'$ACCOUNT'", "trust_domain_name": "op_svc_rms"}}'

# 3. Turn the recorder on, for VPCs
curl -s -X PUT $W/rms/v1/resource-manager/domains/$ACCOUNT/tracker-config -H 'Content-Type: application/json' \
  -d '{"channel": {"obs": {"bucket_name": "my-config-archive", "region_id": "ap-southeast-1"}}, "selector": {"all_supported": false, "resource_types": ["vpc.vpcs"]}, "agency_name": "rms_tracker_agency"}'

# 4. A VPC, then a capture (WeiStack also captures by itself, within -config-interval)
VPC=$(curl -s -X POST $W/vpc/v1/$PROJECT/vpcs -d '{"vpc": {"name": "shop-vpc", "cidr": "10.0.0.0/16"}}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["vpc"]["id"])')
curl -s -X POST $W/_weistack/config/capture

# 5. What Config knows
curl -s "$W/rms/v1/resource-manager/domains/$ACCOUNT/tracked-resources?type=vpc.vpcs"

# 6. Rename it, capture, and read its history
curl -s -X PUT $W/vpc/v1/$PROJECT/vpcs/$VPC -d '{"vpc": {"name": "shop-vpc-prod"}}'
curl -s -X POST $W/_weistack/config/capture
curl -s "$W/rms/v1/resource-manager/domains/$ACCOUNT/resources/$VPC/history?chronological_order=forward"

# 7. The snapshot the first capture wrote to the bucket
curl -s "$W/obs/my-config-archive?prefix=RMSLogs"
```

The history lists `ResourceChanged.CREATE` for `shop-vpc`, then
`ResourceChanged.UPDATE` for `shop-vpc-prod` (and possibly one more
UPDATE, if WeiStack's own capture saw the VPC while it was `CREATING`).
To send each change to SMN as well, add `"smn": {"region_id": ...,
"project_id": ..., "topic_urn": ...}` to `channel`, with a topic made as
in `docs/services/smn.md`.

## The resource recorder

`PUT tracker-config` takes, as documented:

- `channel`: `smn` (`region_id`, `project_id`, `topic_urn`), `obs`
  (`bucket_name`, `bucket_prefix`, `region_id`), or both; at least one;
- `selector`: `all_supported`, and `resource_types` (`provider.type` names,
  as `GET providers` lists them) when not all;
- `retention_period_in_days`: 30 to 2557, default 2557;
- `agency_name`, normally `rms_tracker_agency`.

The bucket, the topic and the agency must exist in the account. A bucket or
topic that is missing, or another account's, is refused alike with 400
`RMS.00010002`, and an `X-WeiStack-Hint` header says which target. Under
`-iam=accept`, a bucket made with a key WeiStack does not know belongs to no
account and is accepted, as CTS's trackers accept it. Under `-iam=enforce` it
is refused. A missing
agency is 400 `RMS.00010004`.

**Notifications to SMN.** With `channel.smn`, every recorded change is
published to the topic, as Huawei's notification models `ResourceChanged`
and `ResourceRelationChanged` (Config user guide, "Notification Models"):
the message is the notification's JSON, and its subscribers get it as any
SMN message. Delivery:

- starts from the `PUT`: changes recorded before it, or while the recorder
  had no SMN channel, are not sent;
- keeps order, and is at least once: a message that cannot be published is
  sent again after the next capture, and a restart may repeat the last one;
- checks, before each delivery, that the agency still exists and is
  delegated to Config, and that the topic still exists in a project of the
  account. If not, nothing is sent, the refusal is audited
  (`rms.notification.deliver`, decision `refused`) and logged once, and
  recording goes on; the held changes are sent once it is fixed.

An agency is delegated to Config when it is a classic agency for the cloud
service `op_svc_rms`, or an IAM 5.0 agency whose trust policy lets
`service.RMS` or `service.Config` assume it.

**Snapshots in OBS.** With `channel.obs` set, WeiStack writes a snapshot of
the account's resources to the bucket every `-config-snapshot-interval`
(24 hours by default, as Huawei does), the first at the next capture after
the bucket is set or changed:

- Each file is gzipped JSON, `{"snapshot_id", "snapshot_time", "items":
  [{"resource", "relations"}]}`, with at most 2,000 resources; more take
  more files (`part-2`, ...). Deleted resources are left out.
- The key is Huawei's:
  `{bucket_prefix}/RMSLogs/{domain_id}/Snapshot/{yyyy}/{m}/{d}/{domain_id}_Snapshot_{region_id}_ResourceSnapshot_{time}_{snapshot_id}_part-{n}.json.gz`.
- With `channel.smn` set too, `SnapshotArchiveCompleted` names the files.
- Before each snapshot WeiStack checks the agency, as for notifications,
  and that the bucket still exists and is the account's. If not, nothing is
  written, the refusal is audited and logged once, and the snapshot is
  written once it is fixed.
- A snapshot that fails part-way is written again under the same ID and
  keys. `SnapshotArchiveCompleted` is kept until the topic takes it, and
  sent after a later capture if the topic was down (the last 100 are
  kept).

**Change files in OBS.** With both `channel.obs` and `channel.smn` set, as
Huawei requires, WeiStack writes the changes since its last file to the
bucket every `-config-notification-interval` (6 hours by default):

- One file per resource type, gzipped JSON `{"notification_items": [...]}`
  holding the same `ResourceChanged` messages the topic receives. Relation
  changes are not in them, as in Huawei's model.
- The key is Huawei's:
  `{bucket_prefix}/RMSLogs/{domain_id}/Notification/{yyyy}/{m}/{d}/NotificationChunk/{domain_id}_Notification_{region_id}_NotificationChunk_{PROVIDER}_{TYPE}_{first}_{last}.json.gz`,
  where `first` and `last` are the capture times of the first and last
  change in the file.
- Each file is announced with `NotificationArchiveCompleted`.
- An interval with no changes writes no file. Files start when the topic is
  set: changes made while there was none are in neither.
- The same checks and refusals apply as for snapshots; held changes are
  written once the bucket or agency is fixed, unless retention has removed
  them by then.
- Changing or removing the topic drops the archive messages still waiting
  for it; changing the bucket drops a snapshot in progress. Deleting the
  recorder drops both.

The recorder records **by capture**: after each change a request makes, and
every `-config-interval` (5 minutes by default) for changes no request made,
such as a server finishing its build. A capture compares every resource with
its recorded copy and writes one history item for each creation, change and
deletion. `POST /_weistack/config/capture` runs one at once and returns when
it is written, so a test can read history without waiting.

- A resource seen in a transitional state, such as a server still building,
  is captured again once WeiStack's transitions have had time to finish.
- A service that is turned off, or that fails to report, leaves its types
  out of that capture: nothing about them is recorded until it reports again.
- Narrowing the selector stops recording the types left out, without a
  deletion; widening it records the new types as created at the next
  capture.
- `DELETE tracker-config` stops recording. What was recorded stays readable,
  as it was, until its retention ends; a new recorder starts from a fresh
  capture.
- Each history item keeps the retention in force when it was written.
  `-config-retention-max` caps it, for machines with little disk.

`GET /_weistack/config/history` shows an account's history as WeiStack
stores it, with what Huawei's history API leaves out: `commit_seq`, a
sequence with no gaps; `generation_id`, which changes when a deleted
resource's name is used again; `source`; and the `request_id` of the request
that made the change ([Configuration](../configuration.md)). A change that
follows later, such as a server that finishes building or is gone at last,
has the ID of the request it follows from. An item has no `request_id` when
no request made the change (a KMS key that goes when its time comes), when
several requests changed the resource between two captures, or when WeiStack
cannot be certain. Requests that only issue temporary
credentials (STS `AssumeAgency`, IAM tokens and temporary access keys) are
not changes: they trigger no capture and do not count.

## Accounts

Under `-iam=enforce`, `{domain_id}` must be the caller's own account:
another, or one that does not exist, is 403 `RMS.00010006`, whatever the
caller's permissions. Under `-iam=accept`, `{domain_id}` selects the account,
and one that does not exist is 400 `RMS.00010008`.

Resources in a project no account owns show in every account. Only the
primary account's recorder records them, so their history is kept once.

## Differences from Huawei Cloud

These are WeiStack's choices where Huawei documents nothing, or where
emulating Huawei would not help a test:

- `all-resources` shows the resources as they are now, whether or not a
  recorder exists. Huawei updates them only while one is enabled, up to 24
  hours late.
- `GET` and `DELETE tracker-config` with no recorder answer 404
  `RMS.00010091` ("The tracker-config is not enabled."). History and
  relationships in an account that never had a recorder answer 400
  `RMS.00010091`. The error carries an `X-WeiStack-Hint` saying how to
  enable it.
- Huawei allows 10 recorder changes a day; WeiStack does not count them.
- A notification's SMN subject is its `notification_type`, and an agency
  counts as Config's by the names above; Huawei documents neither. The
  agency's permissions are not evaluated: it must exist and be delegated to
  Config.
- A change and its reversal within about a second may be captured as no
  change.
- One snapshot, or change file, covers every region; its name carries
  `channel.obs`'s `region_id`. Its date folders and time are UTC; Huawei's example appears
  to use the folder date of UTC+8.
- A bucket that encrypts new objects with a KMS key by default gets no
  snapshot: the refusal says so. In a bucket with SSE-OBS, a snapshot is
  marked SSE-OBS like the bucket's other new objects.
- Under `-iam=accept`, a bucket created with a key WeiStack does not know
  can take snapshots, as it can be set as the recorder's bucket.
- `properties` is filled for five types and `{}` for the rest:
  - `ecs.cloudservers` and `evs.volumes` follow Huawei's examples: the
    service's detail, keys in camelCase. A server's properties are built
    from its own record: security groups carry their IDs, addresses the
    fixed ones, metadata only the platform's keys, and user data never
    appears. A volume's `metadata` is `{}`: the caller's keys and the KMS
    key are left out.
  - `vpc.vpcs`, `vpc.securityGroups` (with its rules) and `obs.buckets`
    (location and default encryption) follow the same rule, but Huawei
    documents no example for them, so their exact fields are WeiStack's
    inference.
  - Tags are not repeated in `properties`; the resource carries them.
- `checksum` is WeiStack's own:
  SHA-256 over the name, tags, properties, relationships, enterprise project
  and state. It changes when they do.
- Resources are found by ID across types. When two share an ID, such as key
  pairs with the same name in two projects, `.../{resource_id}` returns the
  first in the inventory's order; `provider/{provider}/type/{type}` tells
  them apart.
- `name` matches the whole name. `X-Language` may be `zh-cn` or `en-us`;
  names are always in English. Every type is `tracked`, and the console
  fields of `GET providers` are empty.
- Huawei's Go SDK, v0.1.225, has no `tracked-resources` operations and no
  `bucket_prefix` or `retention_period_in_days`; send those as plain signed
  requests.

## Errors

Errors are `{"error_code": "RMS.000100xx", "error_msg": "..."}`, with the
codes and messages of Config's error code table: for example
`RMS.00010002` (resource type), `00010003` (service), `00010004`
(parameter), `00010005` (404, not found), `00010006` (403, access denied),
`00010007` and `00010008` (domain), `00010024` and `00010025` (`limit`),
`00010034` and `00010035` (`marker`), `00010053` (`X-Language`) and
`00010091` (no recorder).

## IAM

| Operations | Action |
| --- | --- |
| List, count, tags and summary, of both families | `rms:resources:list` |
| Detail, of both families | `rms:resources:get` |
| ShowResourceRelations | `rms:resources:summarize` |
| ShowResourceRelationsDetail | `rms:resources:getRelation` |
| ShowResourceHistory | `rms:resources:getHistory` |
| Show, create and delete the recorder | `rms:trackerConfig:get`, `put`, `delete` |
| ListProviders, ListRegions | None |

`PUT tracker-config` supplies the condition keys `rms:TrackerBucketName` and
`rms:TrackerBucketPathPrefix` from its `obs` channel. Tenant Administrator
covers Config, and Tenant Guest its reads. `tracked-resources` needs the
actions of the classic permission table, which the operations' pages do not
repeat.

## Audit

`CreateTrackerConfig` and `DeleteTrackerConfig` are recorded in the
[audit log](../audit.md) as Huawei's `createOrUpdateTrackerConfig` and
`deleteTrackerConfig` (resource type `trackerConfig`). Huawei lists no trace
for Config's queries, so theirs are WeiStack's, named after the operation
(`listAllResources`), marked derived, and reads.
