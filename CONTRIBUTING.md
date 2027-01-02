# Contributing to WeiStack

## Workflow

Work for the next release is collected on `next`. `main` holds what has been
released and is protected: nothing is pushed to it directly.

1. Branch from an up-to-date `next`, and open the pull request against `next`.
   GitHub suggests `main`, so change the base branch. Name the branch
   `<type>/<short-topic>`, for example `feat/vpc-subnets` or
   `fix/ecs-job-status`.
2. Commit in small steps using [Conventional Commits](https://www.conventionalcommits.org/):
   `feat(ecs): add batch stop`, `fix(vpc): reject overlapping subnets`.
   Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`.
3. Push early and open a pull request (draft is fine) so CI runs.
4. CI must be green and review threads resolved before merging.
5. Squash-merge. The pull request title becomes the commit on `next`, so it
   must also be a Conventional Commit. The branch is deleted on merge.

For a release, a maintainer merges `next` into `main` and tags `main`
(`vMAJOR.MINOR.PATCH`, semantic versioning).

## Releasing

Pushing a version tag such as `v0.3.0` runs
[.github/workflows/release.yml](.github/workflows/release.yml): GoReleaser
publishes the binaries and release notes as a GitHub Release, and the image
is built for both architectures and pushed to Docker Hub. That needs the
variable `DOCKERHUB_REPOSITORY` and the secrets `DOCKERHUB_USERNAME` and
`DOCKERHUB_TOKEN` in the repository's Actions settings. `goreleaser release
--snapshot --clean` builds every archive locally without publishing.

The pull request that adds a release's notes (`docs/releases/vX.Y.Z.md`) also
updates the README: its "What's new" section, the version in every example of
the GitHub Action, and anything the release makes out of date. CI fails until
the first two are done.

After a release, add its data fixture for the upgrade test:
`internal/app/testdata/upgrade/generate.sh <version>` (see the
[README there](internal/app/testdata/upgrade/README.md)).

## Local setup

Requirements: Go (version in `go.mod`), `make`, and optionally
[golangci-lint](https://golangci-lint.run/) v2 and Docker.

```bash
make check   # gofmt, vet, lint and race/coverage tests: local baseline
make build   # binary in ./bin
make help    # every target
```

`make check` is not the complete CI matrix. CI also runs `make vuln`,
`make fuzz FUZZTIME=10s`, `make perf`, and the SDK and Terraform scenarios
(including runs with `-iam=enforce`). Use `make test-sdk`,
`make test-terraform`, `make perf`, and `make vuln` locally when changing
the code they cover.

Code that parses what clients or files send (signatures, request
bodies, stored records, archives) has fuzz targets (`func FuzzX` in a
`_test.go` file). `make fuzz` runs each for `FUZZTIME` (10s by default);
CI runs them briefly on every change and for five minutes each night. A
failing input lands in the package's `testdata/fuzz/`, where `go test`
replays it from then on: commit it with the fix. Add a target when you
add such a parser.

## Continuous integration

Run `make check` locally before pushing, and batch related fixes into a single
push instead of pushing small fixups one at a time. Superseded pull request
runs are cancelled automatically, but batching pushes avoids wasted runner
minutes.

Required checks (`ci.yml`) are never gated by path filters: the test suite
reads documentation files (`docs/coverage.md`, `docs/services/*.md`,
`docs/inventory.md`), so even Markdown-only changes can break a required check.
Path filters are kept only on non-required workflows (`codeql.yml`,
`examples.yml`, `action.yml`, `service.yml`).

`ci.yml` runs on every push to `main` because the `main` ruleset does not
require pull request branches to be up to date before merging (`strict: false`),
so post-merge CI verifies the merge commit itself. `codeql.yml` keeps its `main`
push trigger as well. `release.yml` calls `ci.yml` as a reusable workflow (with
`contents: read`) before building or publishing binaries and images, so the
exact tagged commit passes full CI before anything is published. Only
`examples.yml` and `action.yml` move from `push: main` to nightly schedules
(alongside `fuzz.yml`), skipping runs when `main` has not changed since the
last successful scheduled run; their path-filtered pull request runs cover what
changed.

| Workflow | Pull requests | Scheduled / `main` | Manual |
| --- | --- | --- | --- |
| `ci.yml` | Every PR (no path filter; reports required checks `lint`, `test`, `image`, `sdk`). | Every push to `main`, and called by `release.yml` on version tags. | `workflow_dispatch` |
| `codeql.yml` | Code PRs (ignores `**/*.md`, `LICENSE`, `.github/ISSUE_TEMPLATE/**`). | Every push to `main` and weekly (`04:41 UTC` Monday). | — |
| `examples.yml` | PRs touching `examples/**`, `action.yml`, `cmd/**`, `internal/**`, or the workflow. | Nightly (`02:37 UTC`), skipped when `main` has not changed since the last successful scheduled run. | `workflow_dispatch` |
| `action.yml` | PRs touching `action.yml`, `cmd/**`, `internal/app/**`, or the workflow. | Nightly (`02:51 UTC`), skipped when `main` has not changed since the last successful scheduled run. | `workflow_dispatch` |
| `service.yml` | PRs touching `internal/service/**`, `internal/app/service*`, `internal/app/activation.go`, `internal/core/config/**`, `internal/tlsca/**`, or the workflow. | — | `workflow_dispatch` |
| `fuzz.yml` | — | Nightly (`03:17 UTC`), five minutes per target, skipped when `main` is unchanged. | `workflow_dispatch` |
| `release.yml` | — | Version tags (`v*.*.*`); runs `ci.yml` before building and publishing. | — |

## Code conventions

- Standard Go layout; application code lives under `internal/`.
- No global mutable state outside `main`; pass dependencies explicitly.
- `context.Context` is the first parameter of anything that does I/O or waits.
- Wrap errors with `%w`; compare with `errors.Is` / `errors.As`.
- Table-driven tests; all tests must pass with `-race`.
- **Limits in tests come from variables, never literals.** A test that
  checks a quota or a service limit sets it in a variable (with
  `quota.For` for quotas) or reads the service's constant, and derives
  every count and expected result from it: `limit := 10`, create
  `limit + 6`, want `limit` created and `6` refused. A test that creates
  more resources than a default quota allows, and is not about quotas,
  raises that quota from its own count, as in
  `"WEISTACK_QUOTAS=" + quota.Format(map[quota.Key]int{quota.VPCVPC: n})`.
  The one place Huawei's published defaults are written out is
  `internal/core/quota/quota_test.go`, which checks the table itself.

## Reporting and fixing bugs

Every fix starts from an issue, so there is one place that says what is
wrong, how bad it is, and what fixed it. That includes bugs the
maintainers find themselves.

1. **Report.** Open an issue with the **Bug report** form, or the
   **Fidelity gap** form when WeiStack answers differently from Huawei
   Cloud. The form asks for what happened, what you expected, steps to
   reproduce, the `weistack version` output and your environment. It
   labels the issue `needs-triage`. Security problems never go in an
   issue: see [SECURITY.md](SECURITY.md).
2. **Triage.** A maintainer reproduces the bug. If it can't be
   reproduced yet, they label it `needs-repro` and ask for more. Once
   it is reproduced, they label it `confirmed`, and add a comment on
   the blast radius: the services and surfaces affected (API, CLI,
   stored data, audit log, Terraform, SDK), the IAM modes, and whether
   data from earlier releases is involved. They then propose the
   labels: one priority (below), the `area/` labels, `regression` when
   it worked in an earlier release, and `awaiting-approval`.
3. **Approve.** The project lead reviews the proposed labels, changes
   any they disagree with, removes `awaiting-approval` and assigns the
   issue. Work starts only after that.
4. **Fix.** Branch `fix/<issue>-<short-topic>` from `next`, for example
   `fix/142-vpc-cidr-overlap`. The pull request says `Fixes #142`, gives
   the root cause, and adds a **regression test that fails without the
   fix**. A change that breaks clients or stored data is marked
   `fix(scope)!:` with a `BREAKING CHANGE:` footer and labelled
   `breaking-change`. Before 1.0, a breaking change waits for the next
   minor release and never ships in a patch release.
5. **Close.** A maintainer closes the issue once the pull request is
   merged into `next` (GitHub does this by itself only for `main`), and the
   release notes list it.

### Priority

One label per confirmed bug, for how bad it is and how soon it is
fixed:

| Label | Meaning | When it is fixed |
| --- | --- | --- |
| `priority/critical` | Data loss or corruption, a security weakness, a crash, or a broken upgrade | Before anything else, in a patch release |
| `priority/high` | A documented operation or a common client workflow (SDK, Terraform) does not work, with no workaround | In the next release |
| `priority/medium` | Wrong behaviour with a workaround, or a fidelity gap a client notices | When planned |
| `priority/low` | Cosmetic, or a rare edge case | When convenient |

## Proposing and adding a service

A new service follows the same issue-first path as a fix, with a design
step before any code, because a service is many pull requests and its
choices are hard to undo once data is stored.

1. **Propose.** Open an issue with the **New service** form: the
   service, what it's for, the operations proposed, and what is left
   out. It is labelled `new-service` and `needs-triage`.
2. **Design.** A maintainer researches the service and writes the
   design as a comment on the issue, from Huawei's documentation, never
   from memory:
   - the operations, request and response shapes, and every documented
     error code;
   - the IAM actions each operation checks, its dependencies on other
     services, and the system policies and roles;
   - the quotas and their real defaults;
   - the CTS trace name of each operation, and any secret fields beyond
     the global list;
   - the asynchronous states and their lifecycle tasks;
   - what is stored, since stored data must open in every later release;
   - the SDK and Terraform tests that will prove it;
   - the pull requests it will be built in, as a task list.
3. **Approve.** The maintainer proposes the labels (the `area/` label
   for the new service, and `awaiting-approval`). The project lead
   reviews the design and the labels, adds `design-approved`, removes
   `awaiting-approval` and assigns the issue. Only the project lead adds
   `design-approved`, and nothing is built before it.
4. **Build.** Each pull request covers one part of the plan, says
   `Part of #N`, and ticks its task off the list. The last one says
   `Closes #N`. Every operation meets the definition of done in
   [Adding a service](docs/adding-a-service.md).
5. **Close.** The issue closes with the last pull request, and the
   release notes name the new service.

## Fidelity

WeiStack's job is to behave like Huawei Cloud. Any place where we knowingly
differ from the real service is a bug: open an issue with the **Fidelity
gap** form.
