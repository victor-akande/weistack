# VPC coverage

Endpoint: `vpc.{region}.myhuaweicloud.com`, or the `/vpc` path prefix.
Elastic IPs and bandwidths share this endpoint; see [EIP coverage](eip.md).

Legend: **Yes** implemented, **Partial** implemented with the listed gaps,
**No** returns `501 WeiStack.0501`.

## VPCs (v1)

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| CreateVpc | `POST /v1/{project_id}/vpcs` | Yes | Create-time `tags` (`key*value` strings, up to 10 tags) are parsed, validated and stored; v1 VPC responses carry no `tags` field |
| ShowVpc | `GET /v1/{project_id}/vpcs/{vpc_id}` | Yes | v1 VPC responses carry no `tags` field |
| ListVpcs | `GET /v1/{project_id}/vpcs` | Yes | Filters `id`, `enterprise_project_id`; `marker`/`limit`; v1 VPC responses carry no `tags` field |
| UpdateVpc | `PUT /v1/{project_id}/vpcs/{vpc_id}` | Yes | |
| DeleteVpc | `DELETE /v1/{project_id}/vpcs/{vpc_id}` | Yes | |
| ListVpcs (v3) | `GET /v3/{project_id}/vpc/vpcs` | Yes | Filters `id`, `name`, `description`, `cidr`, each repeatable; `marker`/`limit` (at most 2000) with `page_info`; returns stored `tags`. KooCLI's default |
| ShowVpc (v3) | `GET /v3/{project_id}/vpc/vpcs/{vpc_id}` | Yes | `extend_cidrs` is always empty; status `PENDING`/`ACTIVE`; `cloud_resources` counts the default route table and the subnets; returns stored `tags` |
| Other VPC v3 operations | `/v3/{project_id}/vpc/vpcs...` | No | Create, update and delete are not in the public API reference; use v1 |

Behaviour:

- A new VPC is `CREATING` and becomes `OK` after the lifecycle delay. It
  cannot be deleted while `CREATING` (`VPC.0103`).
- Names are optional, at most 64 characters (letters, digits, `_`, `-`, `.`)
  and unique within a project when not empty (`VPC.0115`).
- `cidr` is optional. When set it must be a canonical IPv4 block with a mask
  of 8 to 24 bits, outside `0.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`,
  `169.254.0.0/16`, `198.18.0.0/15`, `214.0.0.0/7` and `240.0.0.0/4`.

## Subnets (v1)

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| CreateSubnet | `POST /v1/{project_id}/subnets` | Yes | Create-time `tags` (`key*value` strings, up to 10 tags) are parsed, validated and stored; v1 subnet responses carry no `tags` field |
| ShowSubnet | `GET /v1/{project_id}/subnets/{subnet_id}` | Yes | |
| ListSubnets | `GET /v1/{project_id}/subnets` | Yes | Filter `vpc_id`; `marker`/`limit` |
| UpdateSubnet | `PUT /v1/{project_id}/vpcs/{vpc_id}/subnets/{subnet_id}` | Yes | Returns `id` and `status` only, as the real API does |
| DeleteSubnet | `DELETE /v1/{project_id}/vpcs/{vpc_id}/subnets/{subnet_id}` | Yes | |
| Private IP API | `/v1/{project_id}/privateips...` | No | Addresses are allocated internally for ECS and RDS |

Behaviour:

- A new subnet is `UNKNOWN` and becomes `ACTIVE` after the lifecycle delay.
- `name`, `cidr`, `gateway_ip` and `vpc_id` are required. The CIDR must be a
  canonical IPv4 block with a mask of at most 29 bits, inside the VPC's block
  and not overlapping a sibling subnet. The gateway must be inside the
  subnet and not its network or broadcast address.
- A subnet's `id` equals its `neutron_network_id`, as in the real v1 API.
- `ipv6_enable` adds `cidr_v6`, `gateway_ip_v6` and `neutron_subnet_id_v6`
  with values from the documentation prefix `2001:db8::/32`. Nothing is
  routed.
- **Private IP allocation.** Each subnet reserves its network address, its
  gateway, its broadcast address and the two addresses below the broadcast
  address, so a `/24` has 251 usable addresses. Addresses are handed out
  lowest-free-first and `available_ip_address_count` tracks them.
- A VPC cannot be deleted while it has subnets, and its CIDR cannot be
  changed to a block that no longer covers them. A subnet cannot be deleted
  while any of its addresses is allocated.

## Ports (v1)

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| ShowPort | `GET /v1/{project_id}/ports/{port_id}` | Yes | |
| ListPorts | `GET /v1/{project_id}/ports` | Yes | Filters `id`, `device_id`, `device_owner`, `network_id`, `mac_address`, `status`, `name`; `marker`/`limit` |
| Creating, updating and deleting ports | | No | |

Ports exist only as the NICs of [ECS](ecs.md) servers, which create and
delete them; the VPC API shows them read-only. A port is `ACTIVE`, has the
server as `device_id` and `compute:{az}` as `device_owner`, carries the
server's security groups and has no allowed address pairs, so clients see
source/destination checking enabled. `network_id` is the subnet's ID and
`fixed_ips[].subnet_id` its `neutron_subnet_id`, as in the real API.

## Security groups (v3)

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| CreateSecurityGroup | `POST /v3/{project_id}/vpc/security-groups` | Yes | `dry_run` supported |
| ShowSecurityGroup | `GET /v3/{project_id}/vpc/security-groups/{id}` | Yes | Includes the group's rules |
| ListSecurityGroups | `GET /v3/{project_id}/vpc/security-groups` | Yes | Filters `id`, `name`, `description` (repeatable), `enterprise_project_id`; `marker`/`limit`; `page_info` |
| UpdateSecurityGroup | `PUT /v3/{project_id}/vpc/security-groups/{id}` | Yes | `dry_run` supported |
| DeleteSecurityGroup | `DELETE /v3/{project_id}/vpc/security-groups/{id}` | Partial | No "in use by a port" check: a group used by a server can be deleted |
| Security groups v1 | `/v1/{project_id}/security-groups[/{id}]` | Yes | Create, show, list, delete. A view of the same groups as v3; `vpc_id` is echoed on create only |
| Security group rules v1 | `/v1/{project_id}/security-group-rules[/{id}]` | Yes | Create, show, list, delete. `port_range_min`/`max` map to v3 `multiport`; a v3 port list shows an open range in v1 |

## Security group rules (v3)

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| CreateSecurityGroupRule | `POST /v3/{project_id}/vpc/security-group-rules` | Partial | `remote_address_group_id` always fails: IP address groups are not emulated |
| ShowSecurityGroupRule | `GET /v3/{project_id}/vpc/security-group-rules/{id}` | Yes | |
| ListSecurityGroupRules | `GET /v3/{project_id}/vpc/security-group-rules` | Yes | All documented filters; `marker`/`limit`; `page_info` |
| DeleteSecurityGroupRule | `DELETE /v3/{project_id}/vpc/security-group-rules/{id}` | Yes | |
| BatchCreateSecurityGroupRules | `POST .../security-groups/{id}/security-group-rules/batch-create` | No | |

Behaviour:

- Every project owns a `default` security group, created the first time
  security groups are used in the project. It cannot be deleted.
- A new group gets four rules at priority 100: allow all egress and allow
  ingress from the group itself, each for IPv4 and IPv6.
- Rule defaults: `ethertype` IPv4, `action` allow, `priority` 1 (range
  1 to 100), `enabled` true. An empty `protocol` means all protocols;
  otherwise `tcp`, `udp`, `icmp` (IPv4 only), `icmpv6` (IPv6 only) or a
  number from 0 to 255. `multiport` needs `tcp` or `udp` and accepts `80`,
  `1-30` or `22,3389,80`.
- **A rule without `multiport` covers every port.** v3 has no
  `port_range_min`, `port_range_max` or `ports` (they are v1 and Neutron
  fields): WeiStack, like JSON decoding everywhere, ignores fields the
  API does not define, so a v3 request that sends them gets an all-ports
  rule and a `201`. The `X-WeiStack-Hint` response header then names the
  ignored fields. Send `"multiport": "443"` for one port. Check the
  rule's `multiport` in the response, or use the v1 API, which takes
  `port_range_min` and `port_range_max`.
- `remote_ip_prefix`, `remote_group_id` and `remote_address_group_id` are
  mutually exclusive. A bare address gains a full-length mask and host bits
  are cleared (`10.1.2.3/16` is stored as `10.1.0.0/16`).
- A rule identical to an existing rule of the group is rejected.
- Deleting a group deletes its rules and any rule of another group that
  names it as `remote_group_id`.
- `dry_run: true` validates the request and returns `202` with code
  `SYS.0202`; nothing is created.

## Two API versions, one set of records

Real clients mix API versions: the Terraform provider creates security groups
with v3 and reads and deletes them with v1. Every version WeiStack serves is a
view of the same stored resources, so a group or rule created through one is
visible, and can be deleted, through the other.

## Resource tags (v2.0)

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| CreateVpcResourceTag, CreateSubnetTag, CreateSecurityGroupTag | `POST /v2.0/{project_id}/{vpcs,subnets,security-groups}/{id}/tags` | Yes | Returns `204 No Content`; upserts by key |
| ShowVpcTags, ShowSubnetTags, ShowSecurityGroupTags | `GET /v2.0/{project_id}/{vpcs,subnets,security-groups}/{id}/tags` | Yes | Returns `200 OK` with `{"tags":[...]}` (`[]` when none) |
| DeleteVpcTag, DeleteSubnetTag, DeleteSecurityGroupTag | `DELETE /v2.0/{project_id}/{vpcs,subnets,security-groups}/{id}/tags/{key}` | Yes | Returns `204 No Content`; idempotent (missing key is a no-op) |
| BatchCreateVpcTags / BatchDeleteVpcTags, BatchCreateSubnetTags / BatchDeleteSubnetTags, BatchCreateSecurityGroupTags / BatchDeleteSecurityGroupTags | `POST /v2.0/{project_id}/{vpcs,subnets,security-groups}/{id}/tags/action` | Yes | Returns `204 No Content`; `action` `create` or `delete`, up to 20 tags per request |
| ListVpcsByTags, ListSubnetsByTags, ListSecurityGroupsByTags | `POST /v2.0/{project_id}/{vpcs,subnets,security-groups}/resource_instances/action` | Yes | `action` `filter` (`limit` 1–1000 default 1000, `offset` ≥ 0 default 0, `matches` on `resource_name`) or `count` |
| ListVpcTags, ListSubnetTags, ListSecurityGroupTags | `GET /v2.0/{project_id}/{vpcs,subnets,security-groups}/tags` | Yes | Returns `200 OK`; project tags sorted by key with distinct values |
| Rest of the Neutron v2.0 API; VPC v3 port and firewall tag routes | `/v2.0/...`, `/v3/{project_id}/vpc/.../tags...` | No | Returns `501 WeiStack.0501` |

Behaviour:

- **Validation and limits.** Tag keys are 1 to 128 characters and values 0 to
  255 characters; the character set is not restricted. A VPC or subnet may hold
  at most 10 tags, and a security group at most 20 tags. Batch requests accept
  at most 20 tags per request. Validation failures return `400 VPC.1801`.
- **Upsert and delete.** Creating a tag whose key already exists overwrites its
  value. Duplicate keys within a single batch request are rejected with
  `400 VPC.1801`. Single and batch deletes are idempotent: deleting a key the
  resource does not have still returns `204 No Content`, and batch deletes do
  not check values.
- **Filter and count.** `resource_instances/action` accepts `action` `filter`
  or `count`. `tags` takes at most 10 unique keys with at most 10 unique values
  per key; resources must match every key (AND) and any value within a key (OR),
  with an empty `values` list matching any value for that key. `matches`
  supports exact `resource_name` matching (value at most 255 characters).
  `filter` returns `resources` (with `resource_detail: null`) and `total_count`
  before paging; `count` returns `{"total_count": n}` only and ignores `limit`
  and `offset`.
- **Project tag list.** `GET .../tags` returns every key used by the project's
  resources of that family, sorted by key, with its distinct values.
- **Not emulated.** The rest of the Neutron v2.0 API, along with VPC v3 port,
  sub-network interface and firewall tag routes, are not emulated and return
  `501 WeiStack.0501`.

## Quotas

| Operation | Method and path | Status | Notes |
| --- | --- | --- | --- |
| ShowQuota | `GET /v1/{project_id}/quotas` | Yes | Optional `type` filter (unknown `type` returns `400 VPC.1207`); includes `vpc`, `subnet`, `securityGroup`, `securityGroupRule`, plus [EIP](eip.md#quotas) (`publicIp`, `shareBandwidth`, `shareBandwidthIP`) and [ELB](elb.md#quotas) (`loadbalancer`, `listener`) entries when enabled |
| ShowQuotaV3 | `GET /v3/{project_id}/vpc/quotas` | Yes | Optional `type` filter; reports `vpc`, `virsubnet`, `security_group` and `security_group_rule` |

Limits are per project and configurable with `-quotas` (see
[Quotas](../quotas.md)).

| Key | Default | Error | Enforced |
| --- | --- | --- | --- |
| `vpc.vpc` | 150 | `409 VPC.0114` | Yes |
| `vpc.subnet` | 400 | `409 VPC.9905` | Yes |
| `vpc.securityGroup` | 100 | v1: `409 VPC.0604`; v3: `409 VPC.9905` | Yes |
| `vpc.securityGroupRule` | 5000 | v1: `409 VPC.0602`; v3: `409 VPC.9905` | Yes |

## Error codes

Errors of the v1 and v2.0 APIs (VPCs, subnets, ports, v1 security groups,
resource tags) are `{"code": "...", "message": "..."}`.
Errors of the v3 API (security groups) are
`{"request_id": "...", "error_code": "...", "error_msg": "..."}`.

| Code | HTTP | When |
| --- | --- | --- |
| `VPC.0101` | 400 | Invalid body, field, ID, `limit` or `marker` |
| `VPC.0114` | 409 | VPC quota exceeded |
| `VPC.0115` | 400 | VPC name already used in the project |
| `VPC.0105` | 404 | VPC does not exist |
| `VPC.0103` | 409 | VPC is still being created |
| `VPC.0104` | 409 | Deleting a VPC that has subnets |
| `VPC.0117` | 400 | New VPC CIDR does not cover an existing subnet |
| `VPC.0003` | 404 | `vpc_id` of a new subnet does not exist |
| `VPC.0201` | 400 | Invalid subnet body, field, ID, `limit` or `marker` |
| `VPC.0212` | 400 | Subnet CIDR malformed or mask longer than 29 bits |
| `VPC.0203` | 400 | Subnet CIDR outside the VPC CIDR |
| `VPC.0204` | 400 | Subnet CIDR overlaps a sibling subnet |
| `VPC.0207` | 400 | Subnet does not belong to the VPC in the path |
| `VPC.0202` | 404 | Subnet does not exist |
| `VPC.0205` | 500 | Subnet is still being created |
| `VPC.0208` | 500 | Deleting a subnet with private IPs in use |
| `VPC.1207` | 400 | Unknown `type` query parameter on `ShowQuota` |
| `VPC.1801` | 400 | Invalid resource tag parameter, duplicate key, tag limit exceeded, or invalid filter, match or action |
| `VPC.2500` | 400 | Invalid port `limit` or `marker` |
| `VPC.2502` | 404 | Port does not exist |
| `VPC.0601` | 400 | Invalid v1 security group or rule request |
| `VPC.0602` | 409 | v1: duplicate rule; deleting the default security group; security group rule quota exceeded |
| `VPC.0603` | 404 | v1: security group or rule does not exist |
| `VPC.0604` | 409 | v1: security group quota exceeded |
| `VPC.9902` | 400 | Invalid security group or rule request |
| `VPC.9902` | 409 | Duplicate rule; deleting the default security group |
| `VPC.9904` | 404 | Security group, rule, remote group or address group does not exist |
| `VPC.9905` | 409 | Subnet quota exceeded, or v3 security group or security group rule quota exceeded |

## Audit

Every request is recorded in the [audit log](../audit.md) with the trace
name and resource type CTS shows for it on Huawei's VPC page, spelling
included: `createVpc`, `modifyVpc` and `modifySubnet` for the updates,
`createSecurity-group`, `deleteSecurity-group-rule`, and resource types
`vpc`, `subnet`, `ports`, `security_groups` and `security-group-rules`.
The v1 and v3 security group routes share their names, as on Huawei's
page. Huawei lists the VPC, subnet, port and security group reads (in
some regions), and they are recorded as read traces.

The tag and quota operations are not listed; their names are derived from the
SDK operation in lower camel case and marked so: for VPCs (resource type
`vpc`), `createVpcResourceTag`, `showVpcTags`, `deleteVpcTag`,
`batchCreateVpcTags`, `batchDeleteVpcTags`, `listVpcsByTags` and
`listVpcTags`; for subnets (`subnet`), `createSubnetTag`, `showSubnetTags`,
`deleteSubnetTag`, `batchCreateSubnetTags`, `batchDeleteSubnetTags`,
`listSubnetsByTags` and `listSubnetTags`; for security groups
(`security_groups`), `createSecurityGroupTag`, `showSecurityGroupTags`,
`deleteSecurityGroupTag`, `batchCreateSecurityGroupTags`,
`batchDeleteSecurityGroupTags`, `listSecurityGroupsByTags` and
`listSecurityGroupTags` (each batch tag action route records the create or
delete trace according to its request body's `action`); and for quotas
(`quota`), `showQuota` and `showQuotaV3`.

A create records the ID it made, and every other route the ID its path
names, also when it is denied. No VPC request or response carries a
secret, so nothing is hidden beyond the audit log's global field names.

## Client compatibility

Every operation marked **Yes** above is exercised through Huawei Cloud's
official Go SDK (`huaweicloud-sdk-go-v3`, `vpc/v2` and `vpc/v3` clients) by
the suite in `test/sdk`, including the SDK's own decoding of error codes,
timestamps and enum values.

## Fidelity notes

Golden files under `internal/services/vpc/testdata/golden` are provisional:
they come from the SDK models and the API reference, not from recorded
traffic. Known open points:

- Which code a missing VPC returns (`VPC.0105` chosen from the error table's
  grouping) and the exact message texts are unverified.
- The API reference lists `VPC.0205` and `VPC.0208` with HTTP 500 and
  `VPC.0202` with 500; the emulator follows it for the first two and returns
  404 for a missing subnet, which is what clients test for.
- The longest subnet mask is given as both 28 and 29 bits in the reference;
  the emulator accepts up to 29.
- The reference documents `VPC.9902` only for a bad ethertype (400) and for
  conflicts (409); the emulator uses it for every invalid v3 request.
- Whether real Huawei Cloud rejects fields the v3 rule API does not define
  (`port_range_min`) or ignores them, as WeiStack does, is unverified
  (#222). Neither the
  [operation's page](https://support.huaweicloud.com/intl/en-us/api-vpc/vpc_apiv3_0016.html)
  nor the
  [error codes](https://support.huaweicloud.com/intl/en-us/api-vpc/vpc_api_0003.html)
  say.
- Whether real Huawei Cloud cascades the deletion of rules that reference a
  deleted group, as OpenStack Neutron does, is unverified.
