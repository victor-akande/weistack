#!/usr/bin/env python3
"""Answers, for one security group: what changed, who did it and why, and
what is behind it.

    ./investigate.py staging-web

- what changed: Config's history of the group (ShowResourceHistory);
- who and why: WeiStack's audit log, by the ID of each rule that changed;
- what is behind it: Config's relationships (ShowResourceRelations).

It takes the same settings as cloud.py. Reading the audit log needs the
administrator's keys.
"""
import datetime
import json
import sys

from cloud import request

CONFIG = "/v1/resource-manager/domains/{account}"


def get(service, path):
    status, raw = request("GET", service, path)
    if status >= 300:
        sys.exit(f"investigate.py: GET {service} {path}: {status} {raw.decode(errors='replace')}")
    return json.loads(raw)


def rules(item):
    """The group's rules in one history item, by ID."""
    properties = (item.get("resource") or {}).get("properties") or {}
    return {r["id"]: r for r in properties.get("securityGroupRules") or []}


def describe(r):
    source = r.get("remoteIpPrefix") or ("this group" if r.get("remoteGroupId") else "anywhere")
    ports = f"port {r['multiport']}" if r.get("multiport") else "all ports"
    return f"{r['direction']} {r.get('protocol') or 'any protocol'} {ports}, {source}"


def clock(t):
    return datetime.datetime.fromisoformat(t[:19]).strftime("%H:%M:%S")


def who(rule_id):
    """The requests that made or deleted a rule, from the audit log."""
    events = get("_weistack", f"/audit?kind=api&resource_id={rule_id}")["events"]
    for e in sorted(events, key=lambda e: e["seq"]):
        if e["op"].get("read_only") or not e["op"]["operation"].startswith(("Create", "Delete")):
            continue
        actor, decision = e["actor"], e["decision"]
        name = actor.get("agency_name") or actor.get("user_name") or actor.get("type")
        print(f"  {clock(e['time'])}  {e['op']['operation']} by {name}: {decision['outcome']}, {e['result']['status']}")
        if e.get("agent", {}).get("reason"):
            print(f"            its reason: \"{e['agent']['reason']}\"")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    name = sys.argv[1]
    found = get("rms", f"{CONFIG}/tracked-resources?type=vpc.securityGroups&name={name}")["resources"]
    if len(found) != 1:
        sys.exit(f"investigate.py: Config has recorded {len(found)} security groups named {name}, not 1")
    group = found[0]["id"]
    print(f"security group {name}, {group}")

    print("\nwhat changed (Config's history, UTC)")
    changed, before = [], {}
    items = get("rms", f"{CONFIG}/resources/{group}/history?chronological_order=Forward")["items"]
    for i, item in enumerate(items):
        now = rules(item)
        print(f"  {clock(item['capture_time'])}  {item['status'].rpartition('.')[2]}")
        if i:
            for sign, ids, state in (("+", now.keys() - before.keys(), now), ("-", before.keys() - now.keys(), before)):
                for r in sorted(ids):
                    print(f"            {sign} {describe(state[r])}")
                    if r not in changed:
                        changed.append(r)
        before = now

    print("\nwho did it, and why (the audit log, UTC)")
    for r in changed:
        who(r)
    if not changed:
        print("  no rule changed since the group was made")

    print("\nwhat is behind it (Config's relationships)")
    relations = get("rms", f"{CONFIG}/resources/{group}/relations?direction=out")["relations"]
    for r in relations:
        other = get("rms", f"{CONFIG}/all-resources/{r['to_resource_id']}")
        print(f"  {r['relation_type']} {r['to_resource_type']} {other['name']}")
    if not relations:
        print("  nothing")


if __name__ == "__main__":
    main()
