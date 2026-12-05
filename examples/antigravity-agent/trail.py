#!/usr/bin/env python3
"""Prints what the guide's agents did, from WeiStack's audit log: each
agent's calls, every change it made with the reason it gave, every
denial with the IAM action and why, and the agents' lifecycle. Calls
made with a revoked agent's session key are tied back to that agent.

It reads `weistack audit tail -output json` on stdin, on the cloud
machine, where the log is:

    sudo -u weistack weistack audit tail -n 100000 -output json -data-dir /var/lib/weistack/data | python3 trail.py
"""
import argparse
import collections
import json
import sys

PREFIX = "weistack-agent-"


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-agent", action="append", help="only this agent (repeatable)")
    a = p.parse_args()

    events = [json.loads(line) for line in sys.stdin if line.startswith("{")]
    keys = {}  # a session's access key ID -> its agent
    for e in events:
        agent = name(e["actor"].get("agency_name"))
        if agent and e["actor"].get("access_key_id"):
            keys[e["actor"]["access_key_id"]] = agent

    calls = collections.defaultdict(collections.Counter)
    changes, denials, after, life = [], [], [], []
    for e in events:
        op, actor, d = e.get("op", {}), e.get("actor", {}), e.get("decision", {})
        agent = name(actor.get("agency_name"))
        if e["kind"] == "api" and not agent and actor.get("access_key_id") in keys:
            after.append((e["time"], keys[actor["access_key_id"]], op.get("operation"), e["result"].get("status")))
            continue
        if e["kind"] in ("admin", "system") and name(op.get("resource_name")) and op.get("operation") in (
                "RegisterAgent", "agent.suspended", "agent.resumed", "agent.revoked", "agent.retired"):
            life.append((e["time"], name(op["resource_name"]), op["operation"], d.get("detail", "")))
            continue
        if e["kind"] == "admin" and op.get("operation") in ("RevokeAgent", "SuspendAgent", "ResumeAgent"):
            life.append((e["time"], op.get("path", "").split("/")[3], op["operation"], "by " + actor.get("user_name", "?")))
            continue
        if e["kind"] != "api" or not agent:
            continue
        calls[agent][d.get("outcome")] += 1
        if d.get("outcome") == "denied":
            denials.append((e["time"], agent, op.get("operation"), ",".join(op.get("actions") or []), d.get("detail", "")))
        elif not op.get("read_only"):
            changes.append((e["time"], agent, op.get("operation"), e["result"].get("status"),
                            (e.get("agent") or {}).get("reason", "")))

    want = set(a.agent or [])
    keep = lambda row: not want or row[1] in want
    print("calls by agent")
    for agent in sorted(calls):
        if not want or agent in want:
            c = calls[agent]
            print(f"  {agent:9} {sum(c.values()):4}  allowed {c['allowed']}, denied {c['denied']}, refused {c['refused']}")
    section("changes, with the reason each agent gave", filter(keep, changes))
    section("denials: the action checked and why", filter(keep, denials))
    section("calls with a revoked agent's session key", filter(keep, after))
    section("the agents' lifecycle", filter(keep, life))


def name(s):
    return s[len(PREFIX):] if s and s.startswith(PREFIX) else None


def section(title, rows):
    rows = sorted(rows)
    print(f"\n{title}")
    if not rows:
        print("  (none)")
    for r in rows:
        print("  " + "  ".join(str(x) for x in (r[0][11:19],) + r[1:]))


if __name__ == "__main__":
    main()
