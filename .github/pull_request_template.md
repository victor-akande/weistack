## Summary

<!-- Bold-led bullets: what changes and why. Link the issue: "Fixes #123". -->

- **...**

<!-- For a bug fix, keep this block. Delete it otherwise. -->
### Bug fix

- **Issue:** Fixes #
- **Root cause:**
- **Regression test:** <!-- the test that fails without this fix -->
- **Breaking change:** no <!-- if yes: what breaks, and mark the commit `fix(scope)!:` with a BREAKING CHANGE footer -->
- **Stored data:** unchanged <!-- or: how data from earlier releases still opens -->

## Test plan

- [ ] Title follows Conventional Commits (`feat(ecs): ...`, `fix(vpc): ...`)
- [ ] `make check` passes
- [ ] Tests added or updated
- [ ] Docs and coverage tables updated where behaviour changed
- [ ] Any difference from real Huawei Cloud behaviour is noted (label: `fidelity`)
