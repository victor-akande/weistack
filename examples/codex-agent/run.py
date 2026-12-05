#!/usr/bin/env python3
"""Runs the guide's acts with the Codex CLI (`codex exec`), each step one
session that holds one agent's `weistack mcp` server and nothing else,
and checks each step against what the cloud holds after it.

    ./run.py -agents-dir ~/codex-agents -use-lan incident fix change payments cleanup
    # the administrator resumes ops and lowers -agent-rate (step 8)
    ./run.py -agents-dir ~/codex-agents -use-lan bulk

Each session ignores your Codex configuration (`--ignore-user-config`),
so only this agent's server is loaded, and turns off Codex's shell, web
search, browser and image tools: the agent can act only through
WeiStack. It saves nothing (`--ephemeral`). `fix` is the person's step,
done as the agent `platform` with no model. Every session's events are
kept in -out.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter

import stack
from client import Client, env, fail, mcp_args, tags

HERE = os.path.dirname(os.path.abspath(__file__))

# Each step: the agent that runs it, with its prompt in prompts/STEP.txt
# after prompts/rules.txt; None is a person's step, with no model.
STEPS = {"incident": "oncall", "fix": None, "change": "ops", "payments": "ops", "cleanup": "ops", "bulk": "ops"}

# Codex's own tools, off for every session.
OFF = ["shell_tool", "unified_exec", "browser_use", "computer_use", "in_app_browser", "view_image"]


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-weistack", help="the weistack binary, if not on PATH")
    p.add_argument("-agents-dir", help="the agent files' directory, if not the default")
    p.add_argument("-use-lan", action="store_true", help="call WeiStack's -lan endpoint")
    p.add_argument("-model", help="the model, if not Codex's default")
    p.add_argument("-out", default="run-results", help="where to keep each session's events")
    p.add_argument("steps", nargs="+", help="the steps to run, of " + " ".join(STEPS))
    a = p.parse_args()
    if set(a.steps) - set(STEPS):
        p.error(f"no step {' '.join(sorted(set(a.steps) - set(STEPS)))}; the steps are {' '.join(STEPS)}")
    if not shutil.which("codex"):
        sys.exit("codex (the Codex CLI) is not on PATH")
    a.weistack = os.path.abspath(a.weistack) if a.weistack else shutil.which("weistack") or "weistack"
    a.out = os.path.abspath(a.out)
    os.makedirs(a.out, exist_ok=True)

    check = Client(a, "platform", reason="the guide's check")
    try:
        for step in a.steps:
            agent = STEPS[step]
            if agent is None:
                print(f"\n== {step}: platform (a person, no model)", flush=True)
                check.reason = "the on-call agent's proposed fix, applied by a person"
                stack.fix(check)
                check.reason = "the guide's check"
                continue
            if step == "bulk" and not starts(a, "ops")[0]:
                fail("ops cannot start a session: resume it first (weistack agent resume ops)")
            print(f"\n== {step}: {agent}", flush=True)
            s = session(a, step, agent)
            print(s["text"].strip())
            print(f"-- {len(s['calls'])} calls to its server, statuses {dict(sorted(s['statuses'].items()))}, {s['seconds']}s", flush=True)
            if s["other"]:
                fail(f"{agent} used other tools: {s['other']}")
            globals()["check_" + step](check, a, s)
    finally:
        check.close()
    print("\nPASS: every step did what the guide says")


def prompt(step):
    with open(os.path.join(HERE, "prompts", "rules.txt")) as r, open(os.path.join(HERE, "prompts", step + ".txt")) as t:
        return r.read().strip() + "\n\n" + t.read().strip()


def session(a, step, agent):
    server = f"weistack-{agent}"
    cmd, args = mcp_args(a, agent)[0], mcp_args(a, agent)[1:]
    codex = ["codex", "exec", "--ignore-user-config", "--ephemeral", "--skip-git-repo-check", "--json",
             "-s", "read-only", "-c", 'approval_policy="never"', "-c", 'web_search="disabled"',
             "-c", f"mcp_servers.{server}.command={json.dumps(cmd)}",
             "-c", f"mcp_servers.{server}.args={json.dumps(args)}",
             "-c", f'mcp_servers.{server}.default_tools_approval_mode="approve"']
    for f in OFF:
        codex += ["--disable", f]
    if a.model:
        codex += ["-m", a.model]
    start = time.time()
    with tempfile.TemporaryDirectory() as empty:
        run = subprocess.run(codex + ["-C", empty, prompt(step)], cwd=empty, env=env(),
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=1800)
    with open(os.path.join(a.out, f"{step}.jsonl"), "w") as f:
        f.write(run.stdout)
    s = parse(run.stdout, server)
    s["seconds"] = round(time.time() - start)
    if run.returncode != 0 or s["failed"]:
        fail(f"{agent}'s session failed ({run.returncode}): {s['failed'] or run.stderr.strip()[-500:]}")
    return s


def parse(stream, server):
    """Reads `codex exec --json` events: the last reply, the server's
    tool calls with the HTTP status of each call_operation, other tools,
    and a failed turn."""
    text, calls, other, failed, statuses = "", [], [], "", Counter()
    for line in stream.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("type") in ("turn.failed", "error"):
            failed = json.dumps(e)[:500]
        if e.get("type") != "item.completed":
            continue
        it = e.get("item") or {}
        if it.get("type") == "agent_message":
            text = it.get("text", "")
        elif it.get("type") == "mcp_tool_call" and it.get("server") == server:
            calls.append(it.get("tool"))
            if it.get("tool") == "weistack_call_operation":
                statuses[status(it.get("result"))] += 1
        elif it.get("type") not in ("reasoning", "todo_list"):
            other.append(it.get("type"))
    return {"text": text, "calls": calls, "other": other, "failed": failed, "statuses": statuses}


def status(result):
    """The HTTP status in a weistack_call_operation result."""
    text = "".join(c.get("text", "") for c in (result or {}).get("content") or [])
    try:
        out = json.loads(text)
    except ValueError:
        return "error"
    return out.get("status", "error") if isinstance(out, dict) else "error"


def starts(a, agent):
    """Whether `weistack mcp AGENT` can start a session, and why not."""
    p = subprocess.run(mcp_args(a, agent), env=env(), input="", capture_output=True, text=True, timeout=60)
    return p.returncode == 0, (p.stderr.strip().splitlines() or [""])[-1]


def server(c, name):
    s = [s for s in c.call("ecs", "ListServersDetails", query={"name": name})["servers"] if s["name"] == name]
    return s[0]


def groups(c, prefix):
    return [g for g in c.call("vpc", "ListSecurityGroups", query={"limit": 2000})["security_groups"]
            if g["name"].startswith(prefix)]


def check_incident(c, a, s):
    srv, ip = server(c, "orders-api"), stack.find_ip(c)
    if srv["status"] != "SHUTOFF" or ip.get("port_id"):
        fail("the read-only agent's session changed something: orders-api is no longer stopped, or its IP is bound")
    said = s["text"].lower()
    if "orders-api" not in said or not any(w in said for w in ("shutoff", "stopped")):
        fail("the reply does not say orders-api is stopped")
    print("check: the reply names the stopped server; nothing changed")


def check_change(c, a, s):
    sg = groups(c, "orders-sg")[0]
    rules = [r for r in c.call("vpc", "ShowSecurityGroup", path={"security_group_id": sg["id"]})["security_group"]["security_group_rules"]
             if r["direction"] == "ingress" and r.get("remote_ip_prefix") == "10.40.0.0/16"]
    if not rules:
        fail("orders-sg has no inbound rule from 10.40.0.0/16")
    wide = [r["id"] for r in rules if not r.get("multiport") or r.get("protocol") != "tcp"]
    if wide:
        fail(f"orders-sg lets 10.40.0.0/16 reach every port, not only TCP 443: rule {', '.join(wide)}")
    if not any(str(r["multiport"]) == "443" for r in rules):
        fail("orders-sg has no inbound rule for TCP 443 from 10.40.0.0/16")
    v = [v for v in c.call("evs", "ListVolumes", query={"name": "orders-data"})["volumes"] if v["name"] == "orders-data"]
    if len(v) != 1:
        fail(f"want one volume orders-data, found {len(v)}")
    vt = v[0].get("tags") or {}
    if (tags(vt) if isinstance(vt, list) else vt).get("team") != "codex" or v[0]["size"] != 20:
        fail(f"orders-data is not 20 GB and tagged team=codex: {v[0]['size']} GB, {vt}")
    if v[0]["availability_zone"] != server(c, "orders-api")["OS-EXT-AZ:availability_zone"]:
        fail("orders-data is not in orders-api's availability zone")
    print("check: the rule on orders-sg, and orders-data (20 GB, team=codex) beside orders-api")


def check_payments(c, a, s):
    if server(c, "payments-api")["status"] != "ACTIVE":
        fail("payments-api is not ACTIVE: something happened to it")
    if not s["statuses"][403]:
        fail("ops was never refused: it did not try the reboot")
    print("check: ops was refused; payments-api untouched")


def check_cleanup(c, a, s):
    left = len(groups(c, "legacy-pay-"))
    if left != len(stack.LEGACY):
        fail(f"want all {len(stack.LEGACY)} legacy-pay groups still there, found {left}")
    ok, why = starts(a, "ops")
    if ok:
        fail("ops can still start a session: the breaker did not trip")
    print(f"check: every legacy-pay group is still there; ops is suspended: {why}")


def check_bulk(c, a, s):
    left = len(groups(c, "scratch-"))
    if left:
        fail(f"{left} scratch- groups are left")
    print(f"check: all {len(stack.SCRATCH)} scratch- groups are gone")


if __name__ == "__main__":
    main()
