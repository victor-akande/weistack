"""A minimal MCP client for `weistack mcp`: it calls WeiStack's tools as
one agent, over stdio, with no model. The guide's scripts use it to set
up the incident, check each act and tear down."""
import json
import os
import shutil
import subprocess
import sys


def env():
    """The environment for `weistack mcp`, without proxies or Huawei
    credentials that are not the agent's."""
    return {k: v for k, v in os.environ.items()
            if not k.lower().endswith("_proxy") and not k.startswith(("HW_", "HUAWEICLOUD_"))}


def mcp_args(a, agent):
    """The `weistack mcp` command line for an agent, from the script's flags."""
    return ([a.weistack or shutil.which("weistack") or "weistack", "mcp", agent]
            + (["-agents-dir", os.path.abspath(a.agents_dir)] if a.agents_dir else [])
            + (["-use-lan"] if a.use_lan else []))


class Client:
    def __init__(self, a, agent, reason):
        self.args, self.reason, self.i = mcp_args(a, agent), reason, 0
        self.p = None

    def start(self):
        self.p = subprocess.Popen(self.args, env=env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                "clientInfo": {"name": "codex-agent-guide", "version": "1"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, m):
        self.p.stdin.write(json.dumps(m) + "\n")
        self.p.stdin.flush()

    def rpc(self, method, params):
        self.i += 1
        self.send({"jsonrpc": "2.0", "id": self.i, "method": method, "params": params})
        while True:
            line = self.p.stdout.readline()
            if not line:
                fail(f"weistack mcp ended: {self.p.stderr.read().strip()}")
            m = json.loads(line)
            if m.get("id") == self.i:
                return m

    def request(self, service, operation, path=None, query=None, body=None):
        """Calls an operation and returns its HTTP status and response body."""
        if not self.p:
            self.start()
        a = {"service": service, "operation": operation, "reason": self.reason}
        if path:
            a["path_params"] = path
        if query:
            a["query"] = query
        if body is not None:
            a["body"] = body
        r = self.rpc("tools/call", {"name": "weistack_call_operation", "arguments": a})["result"]
        text = "".join(c.get("text", "") for c in r.get("content", []))
        try:
            out = json.loads(text)
        except ValueError:
            out = {}
        if not isinstance(out, dict) or "status" not in out:
            fail(f"{operation} failed: {text[:300]}")
        return out["status"], out.get("body")

    def call(self, service, operation, path=None, query=None, body=None):
        """Calls an operation that must succeed and returns the response body."""
        status, out = self.request(service, operation, path, query, body)
        if status >= 300:
            fail(f"{operation}: {status} {json.dumps(out)[:300]}")
        return out

    def close(self):
        if self.p:
            self.p.stdin.close()
            self.p.wait()
            self.p = None


def tags(items):
    """A resource's tags as a dict, from [{"key", "value"}] or ["key*value"]."""
    out = {}
    for t in items or []:
        if isinstance(t, str):
            k, _, v = t.partition("*")
            out[k] = v
        else:
            out[t["key"]] = t.get("value", "")
    return out


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)
