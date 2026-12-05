#!/usr/bin/env python3
"""Runs questions.xml against `weistack mcp` with the Antigravity CLI
(`agy`), signed in.

Each question is a separate non-interactive session (`agy -p`). `agy`
reads MCP servers only from the user's mcp_config.json, so the runner
adds the weistack server there under a name unique to the run, and
removes it when the run ends, even when it fails. Each session's
permission rules (`--settings`, never saved) allow that server's tools and
deny shell commands, file writes and URL reads. File reads cannot be
refused, since the agent reads the server's tool descriptions from files
`agy` writes, and `agy` has other tools those rules may not cover (a
browser, web search, subagents). So an answer that used any tool besides
the weistack server's, or read any file but its tool descriptions, is
counted wrong. Otherwise an answer is right when it equals the expected one
exactly, after trimming. Every session's stream is kept in the output
directory, with a summary of answers, tool calls and the agent's
feedback on the tools, as run-claude-code.py writes it.

    test/mcp-eval/run-antigravity.py -agent eval [-use-lan] [1 4 6]

Needs `agy` signed in, and an agent made with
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

PROMPT = """Answer the question below using only the tools of the weistack MCP server (their names start with weistack_). Do not run shell commands, edit files or search the web.

Reply with three parts, in this order, each inside its own tags, as <summary>...</summary>:
1. <summary>: the steps you took, which tools you called with which inputs, what they returned, and how you reached the answer.
2. <feedback>: what about the tools helped or got in the way: their names, their inputs and how well they are described, their results, any errors, and what would make them better, and why.
3. <response>: only the answer: no other words, no formatting, no explanation. A number is just the number; a name is the exact name: <response>42</response>, not <response>: 42. If you cannot find the answer, <response>NOT_FOUND</response>.

Question: """

# Tools that are not calls to anything: asking, answering, finishing.
QUIET = {"finish", "ask_question", "ask_permission", "ask_custom_permission", "list_permissions"}


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-agent", required=True, help="the agent's name (weistack agent create NAME)")
    p.add_argument("-weistack", default=shutil.which("weistack") or "weistack", help="the weistack binary")
    p.add_argument("-agents-dir", help="the agent files' directory, if not the default")
    p.add_argument("-use-lan", action="store_true", help="call WeiStack's -lan endpoint")
    p.add_argument("-model", help="the model, if not agy's default")
    p.add_argument("-out", default="mcp-eval-results-antigravity", help="where to write the results")
    p.add_argument("-questions", default=os.path.join(HERE, "questions.xml"))
    p.add_argument("numbers", nargs="*", type=int, help="only these questions, from 1")
    a = p.parse_args()

    agy = shutil.which("agy")
    if not agy:
        sys.exit("agy (the Antigravity CLI) is not on PATH")
    a.out = os.path.abspath(a.out)
    os.makedirs(a.out, exist_ok=True)
    server = f"weistack-eval-{os.getpid()}"
    args = ["mcp", a.agent] + (["-agents-dir", os.path.abspath(a.agents_dir)] if a.agents_dir else []) + (["-use-lan"] if a.use_lan else [])

    pairs = [(q.findtext("question").strip(), q.findtext("answer").strip())
             for q in ET.parse(a.questions).getroot().iter("qa_pair")]
    numbers = a.numbers or range(1, len(pairs) + 1)
    # The agent starts in an empty directory, and without cloud keys or
    # proxies in its environment: its only way to WeiStack is the server.
    env = {k: v for k, v in os.environ.items()
           if not k.lower().endswith("_proxy") and not k.startswith(("HW_", "HUAWEICLOUD_"))}
    # agy writes each MCP tool's description to a file here, which the
    # agent reads: those reads are of the tools, not of anything else. A
    # rule cannot refuse other reads and keep these (a deny wins over an
    # allow, and an "ask" ends the session), so reads are not refused:
    # any read outside this directory makes the answer wrong.
    tools_dir = os.path.join(os.path.expanduser("~"), ".gemini", "antigravity-cli", "mcp", server)
    settings = json.dumps({"permissions": {
        "allow": [f"mcp({server}/*)"],
        "deny": ["command(*)", "write_file(*)", "read_url(*)"],
    }})
    subprocess.run([agy, "mcp", "add", server, "--", os.path.abspath(a.weistack)] + args,
                   env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)
    rows = []
    try:
        with tempfile.TemporaryDirectory() as empty:
            for n in numbers:
                question, want = pairs[n - 1]
                cmd = [agy, "-p", PROMPT.replace("weistack MCP server", f"{server} MCP server") + question,
                       "--output-format", "stream-json", "--print-timeout", "600s", "--settings", settings]
                if a.model:
                    cmd += ["--model", a.model]
                start = time.time()
                run = subprocess.run(cmd, cwd=empty, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
                with open(os.path.join(a.out, f"q{n:02}.jsonl"), "w") as f:
                    f.write(run.stdout)
                s = parse(run.stdout, server, tools_dir)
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
    finally:
        subprocess.run([agy, "mcp", "remove", server], env=env, stdin=subprocess.DEVNULL, capture_output=True)
        # agy leaves the tool descriptions behind.
        shutil.rmtree(tools_dir, ignore_errors=True)
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(rows, f, indent=1)
    right = sum(r["right"] for r in rows)
    print(f"{right}/{len(rows)} right; results in {a.out}")
    sys.exit(0 if right == len(rows) else 1)


def parse(stream, server, tools_dir):
    """Reads an `agy -p --output-format stream-json` stream: the answer,
    the weistack server's tool calls, any other tool calls, and errors.
    Reading the server's tool descriptions in tools_dir is neither, nor is
    reading a tool result agy saved to a file for the session because it
    was long."""
    text, calls, other, errors = "", [], [], []
    saved = None
    for line in stream.splitlines():
        if not line.startswith("{"):
            continue
        e = json.loads(line)
        if e.get("event") == "init" and e.get("conversation_id"):
            saved = os.path.join(os.path.dirname(os.path.dirname(tools_dir)), "brain",
                                 e["conversation_id"], ".system_generated", "steps")
            continue
        if e.get("event") == "result":
            r = e.get("result") or {}
            text = r.get("response", "")
            if r.get("status") != "SUCCESS":
                errors.append(f"status {r.get('status')}: {r.get('error') or ''}".strip())
            continue
        step = e.get("step_update") or {}
        if step.get("step_type") != "tool" or step.get("state") == "ACTIVE":
            continue
        name = step.get("tool_name", "")
        params = (step.get("tool_info") or {}).get("parameters") or {}
        if name == "call_mcp_tool" and params.get("ServerName") == server:
            calls.append(params.get("ToolName", ""))
        elif name == "view_file" or name == "read_file":
            path = os.path.normpath(params.get("Path") or params.get("AbsolutePath") or "")
            if os.path.dirname(path) != os.path.normpath(tools_dir) and not (
                    saved and path.startswith(saved + os.sep) and path.endswith(os.sep + "output.txt")):
                other.append(name)
        elif name not in QUIET:
            other.append(name)
    return {"text": text, "calls": calls, "other_tools": other, "errors": errors}


def tag(text, name):
    m = re.search(rf"<{name}>(.*?)</{name}>", text, re.S)
    return m.group(1).strip() if m else ""


if __name__ == "__main__":
    main()
