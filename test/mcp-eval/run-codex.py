#!/usr/bin/env python3
"""Runs questions.xml against `weistack mcp` with OpenAI's Codex CLI,
signed in with a ChatGPT account or OPENAI_API_KEY.

Each question is a separate non-interactive session (`codex exec`) with
the weistack MCP server as its only MCP server. Codex cannot turn its
shell off, so the session runs in a read-only sandbox, which has no
network: a shell command cannot reach WeiStack. An answer that used any
tool besides the weistack server's (a shell command, a file change, a web
search) is counted wrong. Otherwise an answer is right when it equals the
expected one exactly, after trimming. Every session's stream is kept in
the output directory, with a summary of answers, tool calls and the
agent's feedback on the tools, as run-claude-code.py writes it.

    test/mcp-eval/run-codex.py -agent eval [-use-lan] [1 4 6]

Needs Codex (`codex`) signed in, and an agent made with
`weistack agent create NAME -policy readonly` on a WeiStack holding the
seed (README.md). Your ~/.codex/config.toml is not read or changed.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))

PROMPT = """Answer the question below using only the tools of the weistack MCP server (their names start with weistack_). Do not run shell commands, edit files or search the web.

Reply with three parts, in this order, each inside its own tags, as <summary>...</summary>:
1. <summary>: the steps you took, which tools you called with which inputs, what they returned, and how you reached the answer.
2. <feedback>: what about the tools helped or got in the way: their names, their inputs and how well they are described, their results, any errors, and what would make them better, and why.
3. <response>: only the answer: no other words, no formatting, no explanation. A number is just the number; a name is the exact name: <response>42</response>, not <response>: 42. If you cannot find the answer, <response>NOT_FOUND</response>.

Question: """

# Item types that are not tool calls.
QUIET = {"agent_message", "reasoning", "todo_list", "error"}


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-agent", required=True, help="the agent's name (weistack agent create NAME)")
    p.add_argument("-weistack", default=shutil.which("weistack") or "weistack", help="the weistack binary")
    p.add_argument("-agents-dir", help="the agent files' directory, if not the default")
    p.add_argument("-use-lan", action="store_true", help="call WeiStack's -lan endpoint")
    p.add_argument("-model", help="the model, if not Codex's default")
    p.add_argument("-out", default="mcp-eval-results-codex", help="where to write the results")
    p.add_argument("-questions", default=os.path.join(HERE, "questions.xml"))
    p.add_argument("numbers", nargs="*", type=int, help="only these questions, from 1")
    a = p.parse_args()

    codex = shutil.which("codex")
    if not codex:
        sys.exit("codex (the Codex CLI) is not on PATH")
    a.out = os.path.abspath(a.out)
    os.makedirs(a.out, exist_ok=True)
    args = ["mcp", a.agent] + (["-agents-dir", a.agents_dir] if a.agents_dir else []) + (["-use-lan"] if a.use_lan else [])

    pairs = [(q.findtext("question").strip(), q.findtext("answer").strip())
             for q in ET.parse(a.questions).getroot().iter("qa_pair")]
    numbers = a.numbers or range(1, len(pairs) + 1)
    # The agent starts in an empty directory, and without cloud keys or
    # proxies in its environment: its only way to WeiStack is the server.
    env = {k: v for k, v in os.environ.items()
           if not k.lower().endswith("_proxy") and not k.startswith(("HW_", "HUAWEICLOUD_"))}
    rows = []
    with tempfile.TemporaryDirectory() as empty:
        for n in numbers:
            question, want = pairs[n - 1]
            cmd = [codex, "exec", "--json", "--ephemeral", "--skip-git-repo-check", "--ignore-user-config",
                   "--sandbox", "read-only", "-C", empty,
                   # JSON strings are TOML basic strings.
                   "-c", "mcp_servers.weistack.command=" + json.dumps(os.path.abspath(a.weistack)),
                   "-c", "mcp_servers.weistack.args=" + json.dumps(args),
                   "-c", "mcp_servers.weistack.tool_timeout_sec=120",
                   # No one is there to approve a tool call: the agent's
                   # policy, not a prompt, bounds what it may do.
                   "-c", 'approval_policy="never"',
                   "-c", 'mcp_servers.weistack.default_tools_approval_mode="approve"']
            if a.model:
                cmd += ["--model", a.model]
            cmd.append(PROMPT + question)
            start = time.time()
            run = subprocess.run(cmd, cwd=empty, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
            with open(os.path.join(a.out, f"q{n:02}.jsonl"), "w") as f:
                f.write(run.stdout)
            s = parse(run.stdout)
            got = tag(s["text"], "response")
            row = {"question": n, "want": want, "got": got, "right": got == want and not s["other_tools"],
                   "tool_calls": len(s["calls"]), "tools_used": sorted(set(s["calls"])),
                   "other_tools": s["other_tools"], "model": a.model,
                   "seconds": round(time.time() - start, 1), "feedback": tag(s["text"], "feedback")}
            if run.returncode != 0 or s["errors"]:
                row["error"] = ("\n".join(s["errors"]) or run.stderr)[-2000:]
            rows.append(row)
            other = f", other tools {s['other_tools']}" if s["other_tools"] else ""
            print(f"{'ok  ' if row['right'] else 'FAIL'} {n:2}  want {want!r}, got {got!r}, "
                  f"{len(s['calls'])} tool calls{other}, {row['seconds']}s", flush=True)
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(rows, f, indent=1)
    right = sum(r["right"] for r in rows)
    print(f"{right}/{len(rows)} right; results in {a.out}")
    sys.exit(0 if right == len(rows) else 1)


def parse(stream):
    """Reads a `codex exec --json` stream: the last agent message, the
    weistack server's tool calls, any other tool calls, and errors."""
    text, calls, other, errors = "", [], [], []
    for line in stream.splitlines():
        if not line.startswith("{"):
            continue
        e = json.loads(line)
        if e.get("type") in ("error", "turn.failed"):
            errors.append(e.get("message") or json.dumps(e.get("error")))
            continue
        if e.get("type") != "item.completed":
            continue
        item = e.get("item") or {}
        kind = item.get("type")
        if kind == "agent_message":
            text = item.get("text", "")
        elif kind == "mcp_tool_call" and item.get("server") == "weistack":
            calls.append(item.get("tool", ""))
        elif kind not in QUIET:
            other.append(item.get("tool") or kind)
    return {"text": text, "calls": calls, "other_tools": other, "errors": errors}


def tag(text, name):
    m = re.search(rf"<{name}>(.*?)</{name}>", text, re.S)
    return m.group(1).strip() if m else ""


if __name__ == "__main__":
    main()
