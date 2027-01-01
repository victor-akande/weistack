# Injecting faults

Clients fail in ways that are hard to reproduce against Huawei Cloud: a
server that never builds, an RDS instance stuck in a failed state, API
Gateway throttling a busy script. WeiStack lets you ask for these
failures, so you can test how your code, retry logic or Terraform runs
handle them.

Faults are managed through the admin API at `/_weistack/faults`, and are
not stored: a restart or `POST /_weistack/reset` removes them. Under
`-iam=enforce` the admin API needs the administrator's credentials: use
`weistack admin POST faults '{...}'` instead of `curl`, which signs the
request (see [Checking credentials](enforce.md)).

## Two kinds of fault

### Lifecycle faults

A lifecycle fault makes the next asynchronous transitions of a kind fail.
The resource ends the way a failed operation leaves it in the cloud, for
example a VPC in `ERROR` or an ECS job in `FAIL`.

```bash
curl -X POST http://localhost:8780/_weistack/faults \
  -d '{"type": "lifecycle", "transition": "ecs.server.build"}'
```

On Windows PowerShell:

```powershell
Invoke-RestMethod -Method Post -Uri "http://localhost:8780/_weistack/faults" -ContentType 'application/json' -Body '{"type": "lifecycle", "transition": "ecs.server.build"}' | ConvertTo-Json -Depth 10
```

| Field | Meaning |
| --- | --- |
| `transition` | A kind from the table below, or a pattern with `*`, such as `ecs.server.*` or `*.*.create` |
| `resource` | Optional: only the transition of this resource ID |
| `times` | How many transitions fail: 1 if omitted, `0` until the fault is removed |

The kinds of transition:

| Service | Kinds |
| --- | --- |
| ECS | `ecs.server.build`, `ecs.server.delete`, `ecs.server.start`, `ecs.server.stop`, `ecs.server.reboot`, `ecs.server.resize`, `ecs.volume.attach`, `ecs.volume.detach` |
| EVS | `evs.volume.create`, `evs.volume.extend`, `evs.volume.delete`, `evs.snapshot.create`, `evs.snapshot.rollback` |
| RDS | `rds.instance.create`, `rds.instance.delete`, `rds.instance.restart`, `rds.instance.resize`, `rds.instance.enlarge`, `rds.instance.backup` |
| IMS | `ims.image.save`, `ims.image.activate` |
| VPC | `vpc.vpc.create`, `vpc.subnet.create` |
| NAT | `nat.gateway.create`, `nat.snat.create`, `nat.dnat.create` (leaves the gateway or rule `INACTIVE`) |
| KPS | `kps.keypair.associate`, `kps.keypair.disassociate` |
| CSMS | `csms.secret.delete` (leaves the secret `PENDING_DELETE`) |
| SMN | `smn.message.deliver` (an attempt fails and is retried) |

### Request faults

A request fault answers the next matching requests with an error, after
an optional delay, or only delays them. It applies before the request's
credentials are checked, where API Gateway throttles.

```bash
# The next two VPC creations are throttled.
curl -X POST http://localhost:8780/_weistack/faults \
  -d '{"type": "request", "service": "vpc", "method": "POST", "path": "/v1/*/vpcs", "status": 429, "times": 2}'

# Every OBS request takes two seconds, until the fault is removed.
curl -X POST http://localhost:8780/_weistack/faults \
  -d '{"type": "request", "service": "obs", "delay_ms": 2000, "times": 0}'
```

On Windows PowerShell:

```powershell
# The next two VPC creations are throttled.
Invoke-RestMethod -Method Post -Uri "http://localhost:8780/_weistack/faults" -ContentType 'application/json' -Body '{"type": "request", "service": "vpc", "method": "POST", "path": "/v1/*/vpcs", "status": 429, "times": 2}' | ConvertTo-Json -Depth 10

# Every OBS request takes two seconds, until the fault is removed.
Invoke-RestMethod -Method Post -Uri "http://localhost:8780/_weistack/faults" -ContentType 'application/json' -Body '{"type": "request", "service": "obs", "delay_ms": 2000, "times": 0}' | ConvertTo-Json -Depth 10
```

| Field | Meaning |
| --- | --- |
| `service` | An enabled service, as `/_weistack/services` names it; optional with a `region` |
| `region` | Optional: only requests to this region, such as `af-south-1`; any if omitted |
| `method` | Optional: an HTTP method; any if omitted |
| `path` | Optional: a path pattern where `*` matches one segment, such as `/v1/*/vpcs`; any if omitted |
| `status` | The error's HTTP status, 400 to 599; omit it to only delay |
| `code`, `message` | Optional: the error's code and message |
| `delay_ms` | Optional: wait this long first, up to 60000 |
| `times` | How many requests are affected: 1 if omitted, `0` until the fault is removed |

Without a `code`, the error is a documented one where Huawei has one:

| Request | Status | Error |
| --- | --- | --- |
| OBS | 503 | `SlowDown`, "Please reduce your request rate." |
| Other services | 429 | `APIGW.0308`, "The throttling threshold has been reached." |
| Any other case | the status | `WeiStack.0<status>`, such as `WeiStack.0502` |

OBS errors are XML; the others are JSON with `error_code`, `error_msg`
and `request_id`.

### A region outage

A request fault with a `region` and no `service` applies to every service
of that region, so you can test what your setup does when a whole region
is down:

```bash
# Every request to af-south-1 fails, until the fault is removed.
curl -X POST http://localhost:8780/_weistack/faults \
  -d '{"type": "request", "region": "af-south-1", "status": 503, "times": 0}'
```

On Windows PowerShell:

```powershell
# Every request to af-south-1 fails, until the fault is removed.
Invoke-RestMethod -Method Post -Uri "http://localhost:8780/_weistack/faults" -ContentType 'application/json' -Body '{"type": "request", "region": "af-south-1", "status": 503, "times": 0}' | ConvertTo-Json -Depth 10
```

- The region is the one in the endpoint's name, such as
  `vpc.af-south-1.myhuaweicloud.com`. A request whose address names no
  region, such as `/vpc/...` on `localhost`, is in WeiStack's own region
  (`-region`), and so is every request to a `-service-ports` listener.
- WeiStack does not check that the region exists: a misspelled one is
  accepted and never applies. `hits`, in the list of faults, shows whether
  a fault has applied.
- Global services (IAM, STS, EPS and Config) belong to no region: the
  outage does not reach them, and a fault that names one of them takes no
  `region`. OBS endpoints do name a region, so OBS is part of the outage.
- For OBS, too, the endpoint counts. A bucket answers only on its own
  region's endpoint, so one in the failed region cannot be read through
  another region's. Two ways to it stay open: an address that names no
  region, such as `obs.localhost`, and copying one of its objects to a
  bucket in another region.
- Only requests fail. Resources keep their state, and work already
  started, such as a server being built, still finishes.
- When several faults match a request, the oldest one applies.

## Managing faults

| Endpoint | Purpose |
| --- | --- |
| `POST /_weistack/faults` | Add a fault; answers 201 with it and its ID |
| `GET /_weistack/faults` | List the faults, with `remaining` and `hits` |
| `DELETE /_weistack/faults/{id}` | Remove one fault |
| `DELETE /_weistack/faults` | Remove every fault |

A fault is dropped once it has applied `times` times. At most 100 faults
can be active.
