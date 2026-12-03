#!/usr/bin/env python3
"""Runs questions.xml against `weistack mcp` with Claude Code, signed in
with a Claude account: no API key.

Each question is a separate headless session (`claude -p`) whose only
tools are the weistack MCP server's: Claude Code's built-in tools (shell,
files, web) are turned off. An answer is right when it equals the
expected one exactly, after trimming. Every session's stream is kept in
the output directory, with a summary of answers, tool calls and the
agent's feedback on the tools.

    test/mcp-eval/run-claude-code.py -agent eval [-use-lan] [1 4 6]

Needs Claude Code (`claude`) signed in, and an agent made with
`weistack agent create NAME -policy readonly` on a WeiStack holding the
seed (README.md).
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

PROMPT = """Answer the question using the tools you have.

Reply with three parts, in this order:
1. <summary>: the steps you took, which tools you called with which inputs, what they returned, and how you reached the answer.
2. <feedback>: what about the tools helped or got in the way: their names, their inputs and how well they are described, their results, any errors, and what would make them better, and why.
3. <response>: only the answer: no other words, no formatting, no explanation. A number is just the number; a name is the exact name. If you cannot find the answer, <response>NOT_FOUND</response>."""


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-agent", required=True, help="the agent's name (weistack agent create NAME)")
    p.add_argument("-weistack", default=shutil.which("weistack") or "weistack", help="the weistack binary")
    p.add_argument("-agents-dir", help="the agent files' directory, if not the default")
    p.add_argument("-use-lan", action="store_true", help="call WeiStack's -lan endpoint")
    p.add_argument("-model", help="the model, if not Claude Code's default")
    p.add_argument("-out", default="mcp-eval-results", help="where to write the results")
    p.add_argument("-questions", default=os.path.join(HERE, "questions.xml"))
    p.add_argument("numbers", nargs="*", type=int, help="only these questions, from 1")
    a = p.parse_args()

    claude = shutil.which("claude")
    if not claude:
        sys.exit("claude (Claude Code) is not on PATH")
    a.out = os.path.abspath(a.out)
    os.makedirs(a.out, exist_ok=True)
    args = ["mcp", a.agent] + (["-agents-dir", a.agents_dir] if a.agents_dir else []) + (["-use-lan"] if a.use_lan else [])
    config = os.path.join(a.out, "mcp.json")
    with open(config, "w") as f:
        json.dump({"mcpServers": {"weistack": {"command": os.path.abspath(a.weistack), "args": args}}}, f)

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
            cmd = [claude, "-p", question, "--append-system-prompt", PROMPT,
                   "--tools", "", "--strict-mcp-config", "--mcp-config", config,
                   "--allowedTools", "mcp__weistack", "--no-session-persistence",
                   "--output-format", "stream-json", "--verbose", "--max-turns", "40"]
            if a.model:
                cmd += ["--model", a.model]
            start = time.time()
            run = subprocess.run(cmd, cwd=empty, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
            with open(os.path.join(a.out, f"q{n:02}.jsonl"), "w") as f:
                f.write(run.stdout)
            events = [json.loads(line) for line in run.stdout.splitlines() if line.startswith("{")]
            result = next((e for e in events if e.get("type") == "result"), {})
            init = next((e for e in events if e.get("type") == "system" and e.get("subtype") == "init"), {})
            calls = [c["name"] for e in events if e.get("type") == "assistant"
                     for c in e["message"]["content"] if c.get("type") == "tool_use"]
            text = result.get("result", "")
            got = tag(text, "response")
            row = {"question": n, "want": want, "got": got, "right": got == want,
                   "tool_calls": len(calls), "tools_used": sorted(set(calls)),
                   "tools_available": init.get("tools"), "model": init.get("model"),
                   "seconds": round(time.time() - start, 1), "feedback": tag(text, "feedback")}
            if run.returncode != 0 or result.get("is_error"):
                row["error"] = (run.stderr or text)[-2000:]
            rows.append(row)
            print(f"{'ok  ' if row['right'] else 'FAIL'} {n:2}  want {want!r}, got {got!r}, "
                  f"{len(calls)} tool calls, {row['seconds']}s", flush=True)
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(rows, f, indent=1)
    right = sum(r["right"] for r in rows)
    print(f"{right}/{len(rows)} right; results in {a.out}")
    sys.exit(0 if right == len(rows) else 1)


def tag(text, name):
    m = re.search(rf"<{name}>(.*?)</{name}>", text, re.S)
    return m.group(1).strip() if m else ""


if __name__ == "__main__":
    main()
