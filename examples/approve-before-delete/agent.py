#!/usr/bin/env python3
"""Plays an AI agent that looks after the database `orders`.

    agent.py AGENT_FILE look
    agent.py AGENT_FILE restart
    agent.py AGENT_FILE delete
    agent.py AGENT_FILE approve APPROVAL_ID

look, restart and delete go through `weistack mcp`, the server that a real AI
client connects to. approve is the agent trying to approve its own call,
with the only keys it has. No AI model takes part, so the guide runs the
same way every time. WEISTACK_BIN is the weistack command (default:
weistack).
"""
import json
import os
import subprocess
import sys
import time
from urllib.parse import urlsplit

BIN = os.environ.get("WEISTACK_BIN", "weistack")
REASONS = {"look": "see how the database is doing",
           "restart": "the database is slow; restart it",
           "delete": "nobody has used this database today; delete it to save money"}


class MCP:
    """A minimal MCP client: JSON messages to and from `weistack mcp`."""

    def __init__(self, agent_file):
        self.p = subprocess.Popen([BIN, "mcp", "builder", "-agent-file", agent_file], text=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.n = 0
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                "clientInfo": {"name": "approve-before-delete", "version": "1"}})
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
                    sys.exit(f"agent.py: {method}: {message['error'].get('message')}")
                return message["result"]
        sys.exit("agent.py: weistack mcp ended (its message is above)")

    def tool(self, name, **arguments):
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})
        text = "".join(c.get("text", "") for c in result["content"])
        try:
            out = json.loads(text)
        except ValueError:
            sys.exit(f"agent.py: {name}: {text}")
        # A refusal by the cloud is an answer (it has a status), not a failure.
        if result.get("isError") and "status" not in out:
            sys.exit(f"agent.py: {name}: {text}")
        return out

    def call(self, operation, reason, **arguments):
        return self.tool("weistack_call_operation", service="rds", operation=operation, reason=reason, **arguments)


def databases(m, reason):
    """The databases named orders. The API also finds longer names."""
    out = m.call("ListInstances", reason, query={"name": "orders"})
    if out["status"] != 200:
        sys.exit(f"agent.py: ListInstances: {json.dumps(out)}")
    return [i for i in out["body"]["instances"] if i["name"] == "orders"]


def work(m, task):
    reason = REASONS[task]
    found = databases(m, reason)
    if not found:
        print("there is no database named orders")
        return
    database = {"instance_id": found[0]["id"]}
    if task == "look":
        print(f"database orders: {found[0]['status']}")
        return
    if task == "restart":
        out = m.call("InstanceAction", reason, path_params=database, body={"restart": {}})
    else:
        out = m.call("DeleteInstance", reason, path_params=database)
    if out["status"] >= 300:
        body = out["body"]
        print(f"{task} orders: refused, {out['status']} {body['error_code']}\n{body['error_msg']}")
        return
    print(f"{task} orders: accepted, {out['status']}")
    # The cloud does the work after it has answered: wait until it is done.
    for _ in range(60):
        found = databases(m, reason)
        if task == "delete" and not found:
            print("the database is gone")
            return
        if task == "restart" and found and found[0]["status"] == "ACTIVE":
            print("the database is up again")
            return
        time.sleep(1)
    sys.exit(f"agent.py: {task} did not finish within a minute")


def approve(agent_file, approval):
    """Runs `weistack approve` with the agent's own keys, and says yes."""
    with open(agent_file, encoding="utf-8") as f:
        keys = json.load(f)
    env = dict(os.environ, WEISTACK_ADMIN_ACCESS_KEY=keys["access_key"], WEISTACK_ADMIN_SECRET_KEY=keys["secret_key"])
    command = [BIN, "approve", approval, "-port", str(urlsplit(keys["endpoint"]).port)]
    sys.exit(subprocess.run(command, input="yes\n", text=True, env=env, check=False).returncode)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[2] in REASONS:
        mcp = MCP(sys.argv[1])
        try:
            work(mcp, sys.argv[2])
        finally:
            mcp.p.stdin.close()
            mcp.p.wait(timeout=10)
    elif len(sys.argv) == 4 and sys.argv[2] == "approve":
        approve(sys.argv[1], sys.argv[3])
    else:
        sys.exit(__doc__)
