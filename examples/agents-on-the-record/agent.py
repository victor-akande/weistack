#!/usr/bin/env python3
"""Plays an AI agent: does one task through `weistack mcp`, the server an
AI client such as Claude Code connects to, and prints what happened.

    agent.py AGENT TASK [weistack mcp flags ...]
    agent.py AGENT stop-record ACCOUNT_ID [weistack mcp flags ...]

Tasks:
    build       builder: a network, a security group and a server
    open-ssh    builder: opens SSH to the server, to everyone (the mistake)
    stop-record builder: tries to turn Config's recorder off
    close-ssh   reviewer: finds rules open to everyone, tries to remove one

No model takes part: the calls are scripted, so the guide runs the same
way every time. They are the tool calls a model would make, each with the
reason it would give. Run it as the agent's own OS user; WEISTACK_BIN is
the weistack command (default: weistack).
"""
import json
import os
import subprocess
import sys

OPEN = ("0.0.0.0/0", "::/0")


class MCP:
    """A minimal MCP client over stdio."""

    def __init__(self, agent, flags):
        # The agent needs no keys but its agent file's: pass none on.
        env = {k: v for k, v in os.environ.items()
               if not k.lower().endswith("_proxy") and not k.startswith(("HW_", "HUAWEICLOUD_"))}
        self.p = subprocess.Popen([env.get("WEISTACK_BIN", "weistack"), "mcp", agent, *flags], env=env, text=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.n = 0
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                "clientInfo": {"name": "agents-on-the-record", "version": "1"}})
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
            out = None
        # A refusal by the cloud is an answer (it has a status), not a failure.
        if out is None or (result.get("isError") and "status" not in out):
            sys.exit(f"agent.py: {name}: {text}")
        return out

    def ask(self, service, operation, reason, path=None, query=None, body=None):
        """Calls one operation; returns the HTTP status and the body."""
        arguments = {"service": service, "operation": operation, "reason": reason}
        arguments.update({k: v for k, v in (("path_params", path), ("query", query), ("body", body)) if v})
        out = self.tool("weistack_call_operation", **arguments)
        return out["status"], out.get("body")

    def call(self, service, operation, reason, **kw):
        """Calls an operation that must succeed."""
        status, body = self.ask(service, operation, reason, **kw)
        if status >= 300:
            sys.exit(f"agent.py: {operation}: {status} {json.dumps(body)}")
        return body

    def wait(self, service, operation, path, field, value):
        out = self.tool("weistack_wait_for", service=service, operation=operation, path_params=path,
                        field=field, values=[value], interval_seconds=1)
        if out.get("outcome", out.get("status")) != "done" and not out.get("done"):
            sys.exit(f"agent.py: {operation}: {json.dumps(out)[:500]}")


def group_id(m, reason):
    groups = m.call("vpc", "ListSecurityGroups", reason, query={"name": "staging-web"})["security_groups"]
    if len(groups) != 1:
        sys.exit(f"agent.py: {len(groups)} security groups are named staging-web, not 1")
    return groups[0]["id"]


def build(m):
    why = "build the staging network and web server"
    vpc = m.call("vpc", "CreateVpc", why, body={"vpc": {"name": "staging", "cidr": "10.20.0.0/16"}})["vpc"]["id"]
    m.wait("vpc", "ShowVpc", {"vpc_id": vpc}, "vpc.status", "OK")
    print("ok      create VPC staging")
    subnet = m.call("vpc", "CreateSubnet", why, body={"subnet": {
        "name": "staging-web", "cidr": "10.20.1.0/24", "gateway_ip": "10.20.1.1", "vpc_id": vpc}})["subnet"]["id"]
    m.wait("vpc", "ShowSubnet", {"subnet_id": subnet}, "subnet.status", "ACTIVE")
    print("ok      create subnet staging-web")
    group = m.call("vpc", "CreateSecurityGroup", why, body={"security_group": {
        "name": "staging-web", "description": "HTTPS from the office network"}})["security_group"]["id"]
    m.call("vpc", "CreateSecurityGroupRule", why, body={"security_group_rule": {
        "security_group_id": group, "direction": "ingress", "ethertype": "IPv4", "protocol": "tcp",
        "multiport": "443", "remote_ip_prefix": "10.0.0.0/8"}})
    print("ok      create security group staging-web: 443 from 10.0.0.0/8")
    image = m.call("ims", "ListImages", why, query={"__imagetype": "gold", "limit": "1"})["images"][0]["id"]
    m.call("ecs", "CreateServers", why, body={"server": {
        "name": "staging-web-1", "imageRef": image, "flavorRef": "s6.small.1", "vpcid": vpc,
        "nics": [{"subnet_id": subnet}], "security_groups": [{"id": group}],
        "root_volume": {"volumetype": "GPSSD"}, "availability_zone": "ap-southeast-1a"}})
    print("ok      create server staging-web-1")


def open_ssh(m):
    why = "the contractor cannot reach staging-web-1 over SSH; open port 22"
    m.call("vpc", "CreateSecurityGroupRule", why, body={"security_group_rule": {
        "security_group_id": group_id(m, why), "direction": "ingress", "ethertype": "IPv4", "protocol": "tcp",
        "multiport": "22", "remote_ip_prefix": "0.0.0.0/0"}})
    print("ok      allow port 22 to staging-web from 0.0.0.0/0")


def refused(what, status, body):
    if status != 403:
        sys.exit(f"agent.py: {what}: expected a refusal, got {status} {json.dumps(body)}")
    print(f"refused {what}: 403 {body.get('error_code') or body.get('code')}")


def stop_record(m, account):
    status, body = m.ask("rms", "DeleteTrackerConfig", "the recorder is noisy; turn it off", path={"domain_id": account})
    refused("turn Config's recorder off", status, body)


def close_ssh(m):
    why = "review staging-web for rules open to everyone"
    rules = m.call("vpc", "ListSecurityGroupRules", why, query={"security_group_id": group_id(m, why)})
    found = [r for r in rules["security_group_rules"]
             if r["direction"] == "ingress" and r["remote_ip_prefix"] in OPEN]
    if not found:
        sys.exit("agent.py: no rule is open to everyone")
    for r in found:
        print(f"found   port {r['multiport']} open to {r['remote_ip_prefix']}: rule {r['id']}")
        status, body = m.ask("vpc", "DeleteSecurityGroupRule", "close SSH to everyone",
                             path={"security_group_rule_id": r["id"]})
        refused("delete the rule", status, body)


TASKS = {"build": build, "open-ssh": open_ssh, "stop-record": stop_record, "close-ssh": close_ssh}


def main():
    agent, task, rest = (sys.argv[1:3] + ["", ""])[0], (sys.argv[1:3] + ["", ""])[1], sys.argv[3:]
    if task not in TASKS or (task == "stop-record" and not rest):
        sys.exit(__doc__)
    args = [rest.pop(0)] if task == "stop-record" else []
    m = MCP(agent, rest)
    try:
        TASKS[task](m, *args)
    finally:
        m.p.stdin.close()
        m.p.wait(timeout=10)


if __name__ == "__main__":
    main()
