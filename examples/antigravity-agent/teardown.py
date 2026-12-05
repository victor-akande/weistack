#!/usr/bin/env python3
"""Deletes what the guide's story made: the servers in the VPC named shop
with the public IPs bound to them, the public IPs the review tagged, the
security group shop-sg, the subnets and the VPC.

None of the story's agents may delete anything, so this runs as a fourth
agent with the operator preset, made for the teardown and revoked after:

    ./teardown.py -agent cleaner -agents-dir agents -use-lan

No model takes part: it calls `weistack mcp cleaner` directly.
"""
import argparse
import os
import shutil
import time

from story import Checker, fail


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-weistack", default=shutil.which("weistack") or "weistack", help="the weistack binary")
    p.add_argument("-agent", default="cleaner", help="the agent that deletes, with the operator preset")
    p.add_argument("-agents-dir", help="the agent files' directory, if not the default")
    p.add_argument("-use-lan", action="store_true", help="call WeiStack's -lan endpoint")
    a = p.parse_args()
    env = {k: v for k, v in os.environ.items()
           if not k.lower().endswith("_proxy") and not k.startswith(("HW_", "HUAWEICLOUD_"))}
    c = Checker(a, env, agent=a.agent)
    try:
        teardown(c)
    finally:
        c.close()


def teardown(c):
    vpcs = [v for v in c.call("vpc", "ListVpcs")["vpcs"] if v["name"] == "shop"]
    if not vpcs:
        print("no VPC named shop: nothing to delete")
        return
    vpc = vpcs[0]["id"]
    subnets = c.call("vpc", "ListSubnets", query={"vpc_id": vpc})["subnets"]
    servers = set()
    for s in subnets:
        for port in c.call("vpc", "ListPorts", query={"network_id": s["id"]})["ports"]:
            if port.get("device_owner", "").startswith("compute:") and port.get("device_id"):
                servers.add(port["device_id"])

    if servers:
        do(c, "ecs", "DeleteServers", body={"servers": [{"id": i} for i in sorted(servers)],
                                            "delete_publicip": True, "delete_volume": True})
        for i in sorted(servers):
            gone(c, "ecs", "ShowServer", {"server_id": i})
        print(f"deleted {len(servers)} servers, with their public IPs")

    for ip in c.call("vpc", "ListPublicips")["publicips"]:
        tags = {t["key"]: t["value"] for t in c.call("vpc", "ShowPublicipTags", path={"publicip_id": ip["id"]})["tags"]}
        if "review" in tags and not ip.get("port_id"):
            do(c, "vpc", "DeletePublicip", path={"publicip_id": ip["id"]})
            print(f"deleted public IP {ip['public_ip_address']} (review={tags['review']})")

    for sg in c.call("vpc", "ListSecurityGroups", query={"name": "shop-sg"})["security_groups"]:
        if {t["key"]: t["value"] for t in sg.get("tags") or []}.get("owner") == "builder":
            do(c, "vpc", "DeleteSecurityGroup", path={"security_group_id": sg["id"]})
            print("deleted security group shop-sg")
    for s in subnets:
        do(c, "vpc", "DeleteSubnet", path={"vpc_id": vpc, "subnet_id": s["id"]})
        gone(c, "vpc", "ShowSubnet", {"subnet_id": s["id"]})
        print(f"deleted subnet {s['name']}")
    do(c, "vpc", "DeleteVpc", path={"vpc_id": vpc})
    print("deleted VPC shop")


def do(c, service, operation, path=None, body=None):
    status, out = c.request(service, operation, path=path, body=body, reason="the guide's teardown")
    if status >= 300:
        fail(f"{operation}: {status} {out}")
    return out


def gone(c, service, operation, path, timeout=120):
    end = time.time() + timeout
    while time.time() < end:
        if c.request(service, operation, path=path)[0] == 404:
            return
        time.sleep(2)
    fail(f"{operation} {path} is still there after {timeout}s")


if __name__ == "__main__":
    main()
