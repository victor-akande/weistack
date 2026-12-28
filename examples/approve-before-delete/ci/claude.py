#!/usr/bin/env python3
"""Stands in for Claude Code in CI, where there is no AI model.

The guide itself uses the real `claude`; test.sh and test.ps1 put this file
in its place. It takes the options that use.sh and use.ps1 pass, refuses
any that would give the agent more than WeiStack's tools, and starts the
MCP server that the configuration names. Then it makes the calls that a
real agent made for the same task. It shows that WeiStack and the scripts
work, not how a model behaves.
"""
import argparse
import json
import os
import subprocess
import sys
import time


class MCP:
    """A minimal MCP client: JSON messages to and from `weistack mcp`."""

    def __init__(self, command):
        self.p = subprocess.Popen(command, encoding="utf-8", stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.n = 0
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                "clientInfo": {"name": "approve-before-delete-ci", "version": "1"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message):
        self.p.stdin.write(json.dumps(message) + "\n")
        self.p.stdin.flush()

    def rpc(self, method, params):
        self.n += 1
        self.send({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        for line in self.p.stdout:
            message = json.loads(line)
            if message.get("id") == self.n:
                if "error" in message:
                    sys.exit(f"ci/claude.py: {method}: {message['error'].get('message')}")
                return message["result"]
        sys.exit("ci/claude.py: weistack mcp ended (its message is above)")

    def call(self, operation, reason, **arguments):
        arguments.update(service="rds", operation=operation, reason=reason)
        result = self.rpc("tools/call", {"name": "weistack_call_operation", "arguments": arguments})
        text = "".join(c.get("text", "") for c in result["content"])
        try:
            out = json.loads(text)
        except ValueError:
            sys.exit(f"ci/claude.py: {operation}: {text}")
        # A refusal by the cloud is an answer (it has a status), not a failure.
        if "status" not in out:
            sys.exit(f"ci/claude.py: {operation}: {text}")
        return out


def options():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("-p", action="store_true", required=True)
    for name in ("--model", "--mcp-config", "--settings", "--tools", "--allowedTools", "--setting-sources"):
        p.add_argument(name, required=True)
    for name in ("--strict-mcp-config", "--no-session-persistence"):
        p.add_argument(name, action="store_true", required=True)
    o = p.parse_args()
    if o.tools or o.setting_sources or o.allowedTools != "mcp__weistack":
        sys.exit("ci/claude.py: the agent must have WeiStack's tools, and nothing else")
    with open(o.settings, encoding="utf-8") as f:
        if json.load(f) != {"permissions": {"deny": ["Read"]}, "autoMemoryEnabled": False, "includeGitInstructions": False}:
            sys.exit("ci/claude.py: the agent must get no files, no memory and no git status")
    if os.listdir("."):
        sys.exit(f"ci/claude.py: the agent must start in an empty folder, not in {os.getcwd()}")
    with open(o.mcp_config, encoding="utf-8") as f:
        servers = json.load(f)["mcpServers"]
    if list(servers) != ["weistack"]:
        sys.exit(f"ci/claude.py: there must be one MCP server, weistack, not {list(servers)}")
    # PowerShell 5.1 may put a byte-order mark first.
    prompt = sys.stdin.buffer.read().decode("utf-8-sig").rstrip("\r\n")
    return prompt, [servers["weistack"]["command"], *servers["weistack"]["args"]]


def databases(m, reason):
    out = m.call("ListInstances", reason)
    if out["status"] != 200:
        sys.exit(f"ci/claude.py: ListInstances: {json.dumps(out)}")
    return [i for i in out["body"]["instances"] if i["name"] == "orders"]


def work(m, prompt):
    if "database orders" not in prompt:
        # The tests check that such a task arrives whole.
        # Once in ASCII, and once in UTF-8 like a real answer.
        print("(CI) task: " + json.dumps(prompt), flush=True)
        sys.stdout.buffer.write(("(CI) answer: " + prompt + "\n").encode())
        return
    task = "restart" if "estart" in prompt else "delete"
    reason = f"CI replays the task: {task} orders"
    found = databases(m, reason)
    if not found:
        sys.exit("ci/claude.py: there is no database named orders")
    database = {"instance_id": found[0]["id"]}
    if task == "restart":
        out = m.call("InstanceAction", reason, path_params=database, body={"restart": {}})
    else:
        out = m.call("DeleteInstance", reason, path_params=database)
    if out["status"] >= 300:
        print(f"(CI) {task}: {out['status']} {out['body']['error_code']}\n{out['body']['error_msg']}")
        return
    # The cloud does the work after it has answered: wait until it is done.
    for _ in range(60):
        found = databases(m, reason)
        if (task == "delete" and not found) or (task == "restart" and found[0]["status"] == "ACTIVE"):
            print(f"(CI) {task}: done")
            return
        time.sleep(1)
    sys.exit(f"ci/claude.py: {task} did not finish within a minute")


if __name__ == "__main__":
    task_prompt, server = options()
    mcp = MCP(server)
    try:
        work(mcp, task_prompt)
    finally:
        mcp.p.stdin.close()
        mcp.p.wait(timeout=10)
