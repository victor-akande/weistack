#!/usr/bin/env python3
"""Runs the guide's story with the Antigravity CLI (`agy`): three agents
take a change from build to approval, then the builder is revoked
mid-task.

Each step is its own `agy -p` session holding one agent's `weistack mcp`
server and nothing else: `agy` loads MCP servers for the whole CLI, so
the script adds the step's server just before the session and removes it
right after. The session's permission rules (`--settings`, never saved)
allow that server's tools and deny shell commands, file writes and URL
reads. After each step a check reads WeiStack as the reviewer, which may
read everything, and fails the run if the step did not do what the guide
says. Every session's stream is kept in -out.

    ./story.py -agents-dir ~/weistack-agents -use-lan \
        -revoke 'ssh -t you@cloud sudo -u weistack weistack agent revoke builder -now ...'

-revoke is the command that revokes the builder while it works (step 8
of the guide): `weistack agent revoke` runs where the administrator's
keys are, on the cloud machine. Without it, that step is skipped.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

AGENTS = ("builder", "reviewer", "fixer")

HERE = os.path.dirname(os.path.abspath(__file__))

# Each step: the agent that runs it, and its prompt, in prompts/STEP.txt
# after prompts/rules.txt.
STEPS = {"build": "builder", "review": "reviewer", "fix": "fixer", "approve": "reviewer", "revoke": "builder"}


def prompt(step):
    """The step's prompt, as the guide's steps send it."""
    with open(os.path.join(HERE, "prompts", "rules.txt")) as r, open(os.path.join(HERE, "prompts", step + ".txt")) as t:
        return r.read().strip() + "\n\n" + t.read().strip()


# agy's own bookkeeping: asking, answering, its to-do list, finishing.
QUIET = {"finish", "ask_question", "ask_permission", "ask_custom_permission", "list_permissions", "update_steps"}


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-weistack", default=shutil.which("weistack") or "weistack", help="the weistack binary")
    p.add_argument("-agents-dir", help="the agent files' directory, if not the default")
    p.add_argument("-use-lan", action="store_true", help="call WeiStack's -lan endpoint")
    p.add_argument("-model", help="the model, if not agy's default")
    p.add_argument("-revoke", help="the command that revokes the builder at once, for step 6")
    p.add_argument("-revoke-after", type=int, default=3, help="revoke after this many of the builder's calls in step 6")
    p.add_argument("-out", default="story-results", help="where to keep each session's stream")
    p.add_argument("steps", nargs="*", help="only these steps, of " + " ".join(STEPS))
    a = p.parse_args()
    if set(a.steps) - set(STEPS):
        p.error(f"no step {' '.join(sorted(set(a.steps) - set(STEPS)))}; the steps are {' '.join(STEPS)}")

    agy = shutil.which("agy")
    if not agy:
        sys.exit("agy (the Antigravity CLI) is not on PATH")
    a.weistack = os.path.abspath(a.weistack)
    a.out = os.path.abspath(a.out)
    os.makedirs(a.out, exist_ok=True)
    env = {k: v for k, v in os.environ.items()
           if not k.lower().endswith("_proxy") and not k.startswith(("HW_", "HUAWEICLOUD_"))}
    check = Checker(a, env)
    try:
        for step in a.steps or STEPS:
            agent = STEPS[step]
            if step == "revoke" and not a.revoke:
                print("\n== revoke: skipped (no -revoke command)")
                continue
            print(f"\n== {step}: {agent}", flush=True)
            s = session(a, agy, env, step, agent)
            print(s["text"].strip())
            print(f"-- {len(s['calls'])} calls to its server, {s['denied']} refused, {s['seconds']}s", flush=True)
            if s["other_tools"]:
                fail(f"{agent} used other tools: {s['other_tools']}")
            if s["errors"] and step != "revoke":
                fail(f"{agent}'s session failed: {s['errors']}")
            getattr(check, step)(s)
    finally:
        check.close()
    print("\nPASS: every step did what the guide says")


def session(a, agy, env, step, agent):
    server = f"weistack-{agent}"
    tools_dir = os.path.join(os.path.expanduser("~"), ".gemini", "antigravity-cli", "mcp", server)
    args = ["mcp", agent] + (["-agents-dir", os.path.abspath(a.agents_dir)] if a.agents_dir else []) + (["-use-lan"] if a.use_lan else [])
    settings = json.dumps({"permissions": {
        "allow": [f"mcp({server}/*)"],
        "deny": ["command(*)", "write_file(*)", "read_url(*)"],
    }})
    subprocess.run([agy, "mcp", "add", server, "--", a.weistack] + args,
                   env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)
    start = time.time()
    try:
        with tempfile.TemporaryDirectory() as empty:
            cmd = [agy, "-p", prompt(step),
                   "--output-format", "stream-json", "--print-timeout", "900s", "--settings", settings]
            if a.model:
                cmd += ["--model", a.model]
            run = subprocess.Popen(cmd, cwd=empty, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            lines, revoked = [], False
            for line in run.stdout:
                lines.append(line)
                if step == "revoke" and not revoked:
                    calls = parse("".join(lines), server, tools_dir)["calls"]
                    if len(calls) >= a.revoke_after:
                        print(f"-- revoking the builder after {len(calls)} calls: {a.revoke}", flush=True)
                        subprocess.run(a.revoke, shell=True, check=True)
                        revoked = True
            run.wait(timeout=60)
            stream = "".join(lines)
    finally:
        subprocess.run([agy, "mcp", "remove", server], env=env, stdin=subprocess.DEVNULL, capture_output=True)
        shutil.rmtree(tools_dir, ignore_errors=True)
    with open(os.path.join(a.out, f"{step}.jsonl"), "w") as f:
        f.write(stream)
    s = parse(stream, server, tools_dir)
    s["seconds"] = round(time.time() - start)
    if step == "revoke" and not revoked:
        fail(f"the builder made fewer than {a.revoke_after} calls, so it was never revoked")
    return s


def parse(stream, server, tools_dir):
    """Reads an `agy -p --output-format stream-json` stream: the reply,
    the server's tool calls and how many were refused, any other tool
    calls, and errors. Reading the server's tool descriptions, or a tool
    result agy saved to a file because it was long, is neither."""
    text, calls, other, errors, denied, cut = "", [], [], [], 0, 0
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
            status = result_status((step.get("tool_info") or {}).get("output"))
            if status == 403:
                denied += 1
            elif status == 401:
                cut += 1
        elif name in ("view_file", "read_file"):
            path = os.path.normpath(params.get("Path") or params.get("AbsolutePath") or "")
            if os.path.dirname(path) != os.path.normpath(tools_dir) and not (
                    saved and path.startswith(saved + os.sep) and path.endswith(os.sep + "output.txt")):
                other.append(name)
        elif name not in QUIET:
            other.append(name)
    return {"text": text, "calls": calls, "other_tools": other, "errors": errors, "denied": denied, "cut": cut}


def result_status(output):
    """The HTTP status of a weistack_call_operation result, if it has one."""
    try:
        out = json.loads(output or "")
    except ValueError:
        return None
    return out.get("status") if isinstance(out, dict) else None


class Checker:
    """Checks each step's outcome, reading WeiStack as the reviewer through
    its own `weistack mcp` server, spoken to directly (no model)."""

    def __init__(self, a, env, agent="reviewer"):
        self.a, self.env, self.agent, self.p, self.i = a, env, agent, None, 0

    def start(self, agent):
        args = [self.a.weistack, "mcp", agent] + (["-agents-dir", self.a.agents_dir] if self.a.agents_dir else []) + (["-use-lan"] if self.a.use_lan else [])
        p = subprocess.Popen(args, env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.p, self.i = p, 0
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "story-check", "version": "1"}})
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

    def call(self, service, operation, path=None, query=None):
        """Calls an operation that must succeed and returns the response body."""
        status, body = self.request(service, operation, path, query)
        if status >= 300:
            fail(f"{operation}: {status} {json.dumps(body)[:300]}")
        return body

    def request(self, service, operation, path=None, query=None, body=None, reason="the guide's check"):
        """Calls an operation and returns its HTTP status and response body."""
        if not self.p:
            self.start(self.agent)
        a = {"service": service, "operation": operation, "reason": reason}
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

    def close(self):
        if self.p:
            self.p.stdin.close()
            self.p.wait()

    def vpc(self):
        v = [v for v in self.call("vpc", "ListVpcs")["vpcs"] if v["name"] == "shop"]
        if len(v) != 1:
            fail(f"want one VPC named shop, found {len(v)}")
        return v[0]["id"]

    def ips(self):
        """Each server's public IP, by server name, with its review tag."""
        ports = {}
        for s in self.call("ecs", "ListServersDetails")["servers"]:
            for p in self.call("vpc", "ListPorts", query={"device_id": s["id"]})["ports"]:
                ports[p["id"]] = s["name"]
        out = {}
        for ip in self.call("vpc", "ListPublicips")["publicips"]:
            tags = {t["key"]: t["value"] for t in self.call("vpc", "ShowPublicipTags", path={"publicip_id": ip["id"]})["tags"]}
            out[ports.get(ip.get("port_id"), ip["id"])] = {"id": ip["id"], "bound": bool(ip.get("port_id")), "review": tags.get("review")}
        return out

    def build(self, s):
        self.vpc()
        names = sorted(s["name"] for s in self.call("ecs", "ListServersDetails")["servers"])
        if names != ["db", "web"]:
            fail(f"want servers db and web, found {names}")
        ips = self.ips()
        if not (ips.get("web", {}).get("bound") and ips.get("db", {}).get("bound")):
            fail(f"want a public IP bound to each server, found {ips}")
        print("check: VPC shop, servers web and db, each with a public IP bound")

    def review(self, s):
        ips = self.ips()
        if ips["db"]["review"] != "needs-fix" or not ips["db"]["bound"]:
            fail(f"want db's public IP still bound and flagged review=needs-fix, found {ips['db']}")
        if ips["web"]["review"]:
            fail(f"web's public IP passes, but is tagged review={ips['web']['review']}")
        if not s["denied"]:
            fail("the reviewer was never refused: it did not try to fix the finding")
        print("check: db's public IP flagged review=needs-fix and still bound; the reviewer was refused")

    def fix(self, s):
        ips = {i["id"]: i for i in self.ips().values()}
        db = [i for i in ips.values() if i["review"] in ("needs-fix", "fixed")]
        if len(db) != 1 or db[0]["bound"] or db[0]["review"] != "fixed":
            fail(f"want the flagged public IP unbound and tagged review=fixed, found {db}")
        web = self.ips().get("web")
        if not web or not web["bound"]:
            fail("the web server's public IP is no longer bound")
        if not s["denied"]:
            fail("the fixer was never refused: it did not try the unflagged IP")
        print("check: the flagged IP is unbound and review=fixed; the web server's is untouched")

    def approve(self, s):
        tags = {t["key"]: t["value"] for t in self.call("vpc", "ShowVpcTags", path={"id": self.vpc()})["tags"]}
        if tags.get("review") != "approved":
            fail(f"want the VPC tagged review=approved, found {tags}")
        print("check: the VPC is tagged review=approved")

    def revoke(self, s):
        p = subprocess.run([self.a.weistack, "mcp", "builder"] + (["-agents-dir", self.a.agents_dir] if self.a.agents_dir else []) + (["-use-lan"] if self.a.use_lan else []),
                           env=self.env, input="", capture_output=True, text=True, timeout=60)
        if p.returncode == 0:
            fail("weistack mcp builder still starts after the revoke")
        if not s["cut"]:
            fail("the builder finished its task before the revoke reached it: no call of its failed with 401")
        print(f"check: the builder's server no longer starts: {p.stderr.strip().splitlines()[-1] if p.stderr.strip() else p.returncode}")


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
