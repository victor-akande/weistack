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
4. Run mcp-builder's
   [`evaluation.py`](https://github.com/anthropics/skills/tree/main/skills/mcp-builder/scripts)
   with `weistack mcp eval` as the server. It needs `ANTHROPIC_API_KEY`;
   name a current model with `-m`, since its default is an old one:

   ```bash
   python evaluation.py -t stdio -c weistack -a mcp eval -m claude-sonnet-5-5 \
     -o report.md test/mcp-eval/questions.xml
   ```

The report gives each answer, whether it is right, and the agent's
feedback on the tools: which were unclear, and what it missed.
