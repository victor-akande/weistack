# Adding a service

Every emulated service follows the same shape. This page describes the
contract the core framework gives you ([Architecture](architecture.md)
explains the framework itself); `internal/server/server_test.go` has a
minimal fake service you can read alongside it.

## Layout

```
internal/services/<name>/
  api.go            handlers and routes
  models.go         request/response types, copied from the official SDK models
  service.go        business rules: validation, state machines, dependency checks
  errors.go         the service's error catalogue (code, HTTP status, message)
  service_test.go   unit tests for the rules
  api_test.go       HTTP-level tests against golden files
```

## 1. Implement `server.Service`

```go
type Service interface {
    Name() string          // endpoint label and path prefix, e.g. "vpc"
    Version() string       // e.g. "v1, v3"
    Routes(r chi.Router)   // register handlers on the real API paths
}
```

Register paths exactly as the real API has them (`/v1/{project_id}/vpcs`). The
server strips the `/{name}` prefix for path-style requests, so a handler never
needs to know how it was reached.

Optional interfaces:

- `server.Resetter`: re-seed state (public images, flavors) after
  `POST /_weistack/reset`.
- `server.BodyLimiter`: override the JSON body limit; return `0` for
  unlimited (OBS uploads).
- `inventory.Reporter`: report the service's resources, tags and
  relationships for `/_weistack/inventory`. Use the type names in
  `core/inventory` and `inventory.Each` to read every region and project;
  `internal/services/vpc/inventory.go` is an example. A service that holds
  resources for accounts implements it. A service served on another's
  host (EIP on VPC's, KPS on KMS's) isn't mounted, so `buildServices`
  passes it to the server in `HostedReporters`, under its host's name.

Then construct the service in `buildServices` in `internal/app/app.go`.

**Every route names its IAM action**, for `-iam=enforce`
(`core/authz`): declare the service with
`r.Use(authz.Service(authz.ServiceOptions{Name, Style, ...}))` and each
route with `r.With(authz.Action("vpc:vpcs:get", authz.Param("vpc", "vpc_id")))`.
The action must be in `core/actions`'s catalogue, copied from the
service's "Identity Policy-based Authorization" table and checked on the
operation's API page. A route whose action depends on its body declares
`authz.Defer()` and calls `authz.Check` once it knows; one Huawei documents
as needing no permission declares `authz.Public()`.
Under `-iam=enforce` a request whose permission nothing has decided cannot
write to the store and is answered `500 WeiStack.0500`, so a handler checks
before it acts. One that lets callers act on what is their own calls
`authz.Own` on that path.
`internal/app/authz_coverage_test.go` fails for a route that declares
nothing.

Some APIs do not put the project ID in the path (IMS, for example). Take it
from `auth.FromContext(ctx).ProjectID`, the `X-Project-Id` header the SDKs
send, and fall back to the emulator's default project.

## 2. Use the core packages

| Need | Package | Notes |
| --- | --- | --- |
| Store resources | `core/store` | `store.Of[T](s, store.Scope{Region, ProjectID, Kind})`; `Update` is an atomic read-modify-write |
| Delayed transitions | `core/lifecycle` | `engine.Schedule(lifecycle.Task{Key: id, Kind: "ecs.server.build", Origin: lifecycle.OriginFrom(ctx).In(t.Region, t.ProjectID), Run: ...})`; `engine.Cancel(id)` on delete. Each kind needs a system trace in `core/actions/traces_system.go` ([audit](audit.md#system-events)) |
| IDs | `core/ids` | `UUID()` for resources, `Hex32()` for jobs |
| Errors | `core/apierr` | `apierr.Write(w, r, style, err)` with the service's envelope style |
| Paging | `core/pagination` | `ParseMarker`/`ByMarker`, `ParseOffset`/`ByOffset` |
| JSON | `core/httpx` | `DecodeJSON`, `WriteJSON` |
| Request metadata | `core/reqctx` | `reqctx.From(ctx).Region`; call `SetOperation("CreateVpc")` so logs name the operation |
| Caller identity | `core/auth` | `auth.FromContext(ctx)` |

Rules that keep the emulator correct under load:

- A callback passed to `Update` may run more than once. Keep it free of side
  effects; allocate IDs and schedule lifecycle tasks outside it.
- Lifecycle tasks run on one shared goroutine. Do a store update and return;
  never block.
- Region comes from `reqctx`, project from the URL. Never read state outside
  the request's scope.

## 3. Definition of done for an operation

1. Request and response types match the SDK model, field for field.
2. A golden-file HTTP test covers success and every documented error.
3. Service rules have table-driven unit tests. Tests of quotas and
   limits take the limit from a variable or the service's constant and
   derive every count from it (see CONTRIBUTING.md, Code conventions).
4. An SDK integration test exercises it through the official client.
5. The operation is listed in the service's coverage table under `docs/`.
6. [`docs/coverage.md`](coverage.md) is regenerated with
   `go test ./internal/app -run TestCoverageDoc -update`. The test fails
   while the page is out of date.
7. The route names its operation with `reqctx.Op` before it is
   authorized, and the operation has an entry in the trace catalogue
   (`internal/core/actions/traces_<service>.go`): CTS's trace name and
   resource type, and the paths of any secret fields the global list
   misses. Creates record the new resource with `SetResource`.
   `TestEveryRouteIsTraced` fails until every route is traced, and the
   canary test fails if a secret reaches the audit log.

8. An operation with a request body has its type in the service's
   `requestBodies` (`bodies.go`), which `r.Use(reqbody.Use(requestBodies))`
   hands to the routes, and an example of the smallest request WeiStack
   accepts in `internal/app/request_examples_test.go`. Then
   `go test ./internal/app -run TestRequiredBodyFields -update` records
   which fields it requires. `weistack_describe_operation` shows both.

A new service starts from an issue and an approved design: see
"Proposing and adding a service" in [CONTRIBUTING.md](../CONTRIBUTING.md).

Anything not implemented must fall through to the default handler, which
returns `501 WeiStack.0501` naming the operation.
