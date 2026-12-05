# MCP evaluation

These are questions for checking how well an AI agent can use
`weistack mcp` when it has nothing else: no shell, no SDK, no docs. They
follow the format of Anthropic's
[mcp-builder evaluations](https://github.com/anthropics/skills/tree/main/skills/mcp-builder).
They measure the tools' names, descriptions and results, not WeiStack's
API.

- [`seed/main.tf`](seed/main.tf) builds a small account: three teams'
  VPCs and subnets, security groups with rules, two servers, two public
  IPs (one bound to a server) and two SMN topics.
- [`questions.xml`](questions.xml) has ten questions about that account.
  Each needs only reads and several calls, joining resources from
  different APIs. Each has one answer, which depends on no ID or time, so
  it is the same on every run.
- [`verify.sh`](verify.sh) checks the questions, not an agent: it
  applies the seed to a fresh WeiStack, works out each answer from the
  API, and compares it with `questions.xml`. Run it after changing the
  seed, the questions, or a service they read.

```bash
test/mcp-eval/verify.sh
```

## Running the evaluation

No model runs in this repository's CI. To evaluate an agent:

1. Start WeiStack with `-iam=enforce`.
2. Apply `seed/main.tf` through WeiStack's proxy, with the
   administrator's keys (`eval "$(weistack credentials)"`, then
   `TF_VAR_access_key` and `TF_VAR_secret_key`), as `verify.sh` does.
3. Create a read-only agent: `weistack agent create eval -policy readonly`.
4. Run the questions, with either runner below.

### With Claude Code, signed in with a Claude account

[`run-claude-code.py`](run-claude-code.py) needs no API key: it uses
Claude Code (`claude`), signed in. Each question is its own headless
session whose only tools are `weistack mcp`'s: Claude Code's shell, file
and web tools are turned off.

```bash
test/mcp-eval/run-claude-code.py -agent eval
```

Add `-use-lan` when WeiStack runs on another machine, `-model` to choose
the model, and question numbers to run only those. The output directory
keeps each session's stream and `summary.json`: each answer, whether it
is right, the tool calls, and the agent's feedback on the tools.

### With Codex

[`run-codex.py`](run-codex.py) runs the same questions with OpenAI's
Codex CLI (`codex`), signed in with a ChatGPT account or
`OPENAI_API_KEY`, and writes the same `summary.json`:

```bash
test/mcp-eval/run-codex.py -agent eval
```

Each question is its own `codex exec` session with `weistack mcp` as its
only MCP server; your `~/.codex/config.toml` is not read. The weistack
tools run without asking, since nobody is there to approve them: the
agent's policy is what bounds them. Codex cannot turn its shell off, so
the session runs in a read-only sandbox, which has no network, and an
answer that used any other tool (a shell command, a file change, a web
search) is counted wrong. The flags are `run-claude-code.py`'s.

The parsers of Codex's and Antigravity's event streams have tests that
need no model:

```bash
python3 -m unittest discover -s test/mcp-eval -p 'test_*.py'
```

### With Antigravity

[`run-antigravity.py`](run-antigravity.py) runs the same questions with
the Antigravity CLI (`agy`), signed in, and writes the same
`summary.json`:

```bash
test/mcp-eval/run-antigravity.py -agent eval
```

Each question is its own `agy -p` session. `agy` reads MCP servers only
from your `mcp_config.json`, so the runner adds `weistack mcp` there under
a name unique to the run (`weistack-eval-<pid>`), and removes it, with
the tool descriptions `agy` keeps for it, when the run ends. Other `agy`
sessions on the machine see the server while the run lasts. Each
session's permission rules, set for that session only, allow the
server's tools and deny shell commands, file writes and URL reads. The
agent reads the tools' descriptions from files `agy` writes, so file
reads cannot be refused; an answer that read any other file, or used any
other tool (a browser, a web search, a subagent), is counted wrong. The
flags are `run-claude-code.py`'s.

### With an API key

mcp-builder's
[`evaluation.py`](https://github.com/anthropics/skills/tree/main/skills/mcp-builder/scripts)
calls the API directly. It needs `ANTHROPIC_API_KEY`; name a current
model with `-m`, since its default is an old one:

```bash
python evaluation.py -t stdio -c weistack -a mcp eval -m claude-sonnet-5-5 \
  -o report.md test/mcp-eval/questions.xml
```

## Results

From runs with Claude Code and `claude-opus-5-5`, across two machines
(WeiStack on one, the agent and `weistack mcp -use-lan` on the other):

- The first run scored 9 of 10. The tenth, the bandwidth of a server's
  public IP, was refused: Tenant Guest, as the IAM 5.0 policy a read-only
  agent holds, granted no EIP reads (#176).
- With that fixed, 10 of 10. The agent made 22 calls to WeiStack, all
  reads and all allowed, and the audit log has each one under the
  agent's session.

From runs with Codex (`codex-cli` 0.174.0, its default model), with
WeiStack and the agent on one machine:

- The first run's agent answered all ten, but wrote one answer as
  `<response>: 10.20.1.1`, outside the tags, so it was scored wrong. The
  prompt now shows the form it wants.
- With that, 10 of 10. The agent made 55 calls, all through the weistack
  tools: no shell command, file change or web search.

From a run with Antigravity (`agy` 1.5.22, its default model), with
WeiStack and the agent on one machine: 10 of 10, in 127 calls, all
through the weistack tools. Besides the tools' descriptions, the agent
read only a long tool result `agy` had saved to a file for it; the first
scoring counted that read as another tool, and the runner now accepts
it. Each question took about a minute, against Codex's half minute.
