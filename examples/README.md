# Examples

Each example is a guide you follow from start to end: every command, what
it does, and what you should see. They are listed in the order to learn
from. New to WeiStack? Do [Getting started](../docs/getting-started.md)
first; it takes ten minutes.

| | Example | You learn to | You need | WeiStack | CI runs it |
| --- | --- | --- | --- | --- | --- |
| 1 | [A bookshop's staging cloud, from Windows PowerShell](windows-powershell/README.md) | build a web shop's whole stack one API call at a time, then sign every request | Windows; nothing else | v0.7.0 | yes |
| 2 | [A production-style web app](web-app/README.md) | deploy, operate, break and recover a three-tier stack shared by a team, with IAM enforced | Linux; Terraform, KooCLI, Python, Go | v0.7.0 | yes |
| 3 | [SSH keys and secrets, operated and audited](keys-and-secrets/README.md) | keep key pairs in KPS and an app's token in CSMS, rotate it, and check who can read it | what 2 needs | v0.7.0 | yes |
| 4 | [An AI agent's session, audited end to end](agent-audit/README.md) | give an agent credentials that expire, and reconstruct what it did from CTS | Linux; Terraform, KooCLI, Python | v0.7.0 | yes |
| 5 | [AI agents run staging safely, and on the record](agents-on-the-record/README.md) | keep agents away from the administrator's keys, record what changes, and be alerted to a dangerous one | Linux or macOS; Python, `jq` | v0.7.1 | yes |
| 6 | [Approve before delete](approve-before-delete/README.md) | let a real AI agent work, but approve yourself before it deletes a database, and see who approved | Linux, macOS or Windows; Terraform, Claude Code and an account for it | v0.8.0 | yes, with a script in place of the model |
| 7 | [Who approved this?](who-approved-this/README.md) | give each person a passkey of their own, so that the log names who agreed, and remove one that is lost | what 6 needs, and two devices that can keep a passkey | v0.9.0 | no: it needs a model and a person |
| 8 | [The night Johannesburg went dark](region-failover/README.md) | run a shop in two regions, lose one, fail over by hand, and measure the downtime and the lost orders | Linux or macOS; Terraform, Python, `jq` | v0.8.0 | yes |
| 9 | [Codex as an agent, from read-only to tag-confined to throttled](codex-agent/README.md) | confine a real AI agent to its team's resources, and stop it when it keeps trying | the Codex CLI and a model | v0.7.0 | no: it needs a model |
| 10 | [Three Antigravity agents, one change, one revoked](antigravity-agent/README.md) | have three real agents build, review and fix a change, and revoke one mid-task | the Antigravity CLI and a model | v0.7.0 | no: it needs a model |
| 11 | [No room at the inn: a Christmas story](no-room-at-the-inn/README.md) | meet quotas, buckets, topics, policies and the audit log, one scene at a time | Linux or macOS; Python, `jq` | v0.7.1 | yes |
| 12 | [Keeping watch by night: a Christmas story](keeping-watch-by-night/README.md) | watch servers through a load balancer's health, and try again when a request fails | Linux or macOS; `curl`, `jq` | v0.7.1 | yes |
| 13 | [The road to Egypt: a Christmas story](the-road-to-egypt/README.md) | encrypt with KMS, move data to another region, and cut off access to the old copy | Linux or macOS; Python, `jq` | v0.7.1 | yes |

**WeiStack** is the earliest release whose commands the guide uses.

**Not sure which?** For Terraform and a team, start with 2. For AI agents,
start with 6, which has a real agent and runs on Windows too, or with 5,
which needs few tools and no model. For a gentle first look in 15 minutes,
start with 11, 12 or 13: three Christmas stories, each of which stands on
its own.

The examples that CI runs have a `test.sh` (`test.ps1` for the PowerShell
one) that does every step and checks it. Read it when a step does not do
what the guide says.
