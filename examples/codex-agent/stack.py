#!/usr/bin/env python3
"""The platform team's side of the guide, run as the agent `platform`
(the operator preset), with no model:

    ./stack.py setup      the orders and payments stacks, an alert topic,
                             and the security groups acts 2 and 3 work on
    ./stack.py break      the incident: orders-api stopped, its public IP
                             unbound, an alert published
    ./stack.py fix        what the on-call agent proposes: start it, bind it
    ./stack.py teardown   delete everything setup made, and what Codex made

Each call gives a reason, so the audit log and CTS say why it was made.
"""
import argparse
import time

from client import Client, fail, tags

VPC, CIDR, SUBNET, GATEWAY = "orders", "10.40.0.0/16", "10.40.1.0/24", "10.40.1.1"
TOPIC = "orders-alerts"
LEGACY = [f"legacy-pay-{i:02d}" for i in range(1, 25)]   # act 2: the payments team's
SCRATCH = [f"scratch-{i:02d}" for i in range(1, 31)]     # act 3: Codex's own


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("command", choices=["setup", "break", "fix", "teardown"])
    p.add_argument("-weistack", help="the weistack binary, if not on PATH")
    p.add_argument("-agent", default="platform", help="the agent to act as, with the operator preset")
    p.add_argument("-agents-dir", help="the agent files' directory, if not the default")
    p.add_argument("-use-lan", action="store_true", help="call WeiStack's -lan endpoint")
    a = p.parse_args()
    c = Client(a, a.agent, reason=f"the guide's {a.command}")
    try:
        {"setup": setup, "break": incident, "fix": fix, "teardown": teardown}[a.command](c)
    finally:
        c.close()


def setup(c):
    if find_vpc(c):
        fail(f"a VPC named {VPC} exists: run ./stack.py teardown first")
    flavor = min(c.call("ecs", "ListFlavors")["flavors"], key=lambda f: (int(f["vcpus"]), int(f["ram"])))["id"]
    image = c.call("ims", "ListImages", query={"imagetype": "gold"})["images"][0]["id"]
    zone = [z["zoneName"] for z in c.call("ecs", "NovaListAvailabilityZones")["availabilityZoneInfo"]
            if z["zoneState"]["available"]][0]

    vpc = c.call("vpc", "CreateVpc", body={"vpc": {"name": VPC, "cidr": CIDR}})["vpc"]["id"]
    subnet = c.call("vpc", "CreateSubnet", body={"subnet": {"name": "orders-subnet", "cidr": SUBNET,
                                                            "gateway_ip": GATEWAY, "vpc_id": vpc}})["subnet"]["id"]
    wait(c, "vpc", "ShowSubnet", {"subnet_id": subnet}, "subnet.status", "ACTIVE")
    sg = {team: group(c, name, team) for team, name in (("codex", "orders-sg"), ("payments", "payments-sg"))}
    print(f"VPC {VPC}, subnet orders-subnet, security groups orders-sg (team=codex) and payments-sg (team=payments)")

    servers = {}
    for name, team in (("orders-api", "codex"), ("payments-api", "payments")):
        servers[name] = c.call("ecs", "CreatePostPaidServers", body={"server": {
            "name": name, "flavorRef": flavor, "imageRef": image, "availability_zone": zone, "vpcid": vpc,
            "nics": [{"subnet_id": subnet}], "security_groups": [{"id": sg[team]}],
            "root_volume": {"volumetype": "SSD", "size": 40},
            "server_tags": [{"key": "team", "value": team}]}})["serverIds"][0]
    for name, sid in servers.items():
        wait(c, "ecs", "ShowServer", {"server_id": sid}, "server.status", "ACTIVE")
    print("servers orders-api (team=codex) and payments-api (team=payments), ACTIVE")

    ip = c.call("vpc", "CreatePublicip", body={
        "publicip": {"type": "5_bgp", "alias": "orders-api-ip"},
        "bandwidth": {"name": "orders-api-bw", "size": 5, "share_type": "PER", "charge_mode": "bandwidth"}})["publicip"]
    wait(c, "vpc", "ShowPublicip", {"publicip_id": ip["id"]}, "publicip.status", "DOWN")
    bind(c, ip["id"], servers["orders-api"])
    print(f"public IP {ip['public_ip_address']} bound to orders-api")

    c.call("smn", "CreateTopic", body={"name": TOPIC, "display_name": "orders alerts"})
    print(f"SMN topic {TOPIC}")
    for name in LEGACY:
        group(c, name, "payments")
    for name in SCRATCH:
        group(c, name, "codex")
    print(f"{len(LEGACY)} security groups legacy-pay-NN (team=payments), {len(SCRATCH)} scratch-NN (team=codex)")


def incident(c):
    server = find_server(c, "orders-api")
    ip = find_ip(c)
    c.call("ecs", "BatchAction", body={"os-stop": {"type": "SOFT", "servers": [{"id": server}]}})
    wait(c, "ecs", "ShowServer", {"server_id": server}, "server.status", "SHUTOFF")
    c.call("vpc", "DisassociatePublicips", path={"publicip_id": ip["id"]}, body={})
    wait(c, "vpc", "ShowPublicip", {"publicip_id": ip["id"]}, "publicip.status", "DOWN")
    c.call("smn", "PublishMessage", path={"topic_urn": topic(c)}, body={
        "subject": "orders-api is unreachable",
        "message": f"Health check of orders-api on {ip['public_ip_address']}:443 failed 3 times: connection timed out."})
    print("orders-api stopped, its public IP unbound, an alert published to " + TOPIC)


def fix(c):
    server = find_server(c, "orders-api")
    c.call("ecs", "BatchAction", body={"os-start": {"servers": [{"id": server}]}})
    wait(c, "ecs", "ShowServer", {"server_id": server}, "server.status", "ACTIVE")
    ip = find_ip(c)
    if not ip.get("port_id"):
        wait(c, "vpc", "ShowPublicip", {"publicip_id": ip["id"]}, "publicip.status", "DOWN")
        bind(c, ip["id"], server)
    print(f"orders-api ACTIVE, public IP {ip['public_ip_address']} bound again")


def teardown(c):
    vpc = find_vpc(c)
    if vpc:
        subnets = c.call("vpc", "ListSubnets", query={"vpc_id": vpc})["subnets"]
        servers = sorted({p["device_id"] for s in subnets
                          for p in c.call("vpc", "ListPorts", query={"network_id": s["id"]})["ports"]
                          if p.get("device_owner", "").startswith("compute:") and p.get("device_id")})
        if servers:
            c.call("ecs", "DeleteServers", body={"servers": [{"id": i} for i in servers],
                                                 "delete_publicip": True, "delete_volume": True})
            for i in servers:
                gone(c, "ecs", "ShowServer", {"server_id": i})
            print(f"deleted {len(servers)} servers, with their public IPs and disks")
    for ip in c.call("vpc", "ListPublicips")["publicips"]:
        if ip.get("alias") == "orders-api-ip":
            c.call("vpc", "DeletePublicip", path={"publicip_id": ip["id"]})
            print(f"deleted public IP {ip['public_ip_address']}")
    for v in c.call("evs", "ListVolumes")["volumes"]:
        if tags(v.get("tags") if isinstance(v.get("tags"), list) else
                [{"key": k, "value": x} for k, x in (v.get("tags") or {}).items()]).get("team") == "codex":
            c.call("evs", "DeleteVolume", path={"volume_id": v["id"]})
            print(f"deleted volume {v['name']}")
    n = 0
    for g in c.call("vpc", "ListSecurityGroups", query={"limit": 2000})["security_groups"]:
        if tags(g.get("tags")).get("team") in ("codex", "payments"):
            c.call("vpc", "DeleteSecurityGroup", path={"security_group_id": g["id"]})
            n += 1
    print(f"deleted {n} security groups")
    if vpc:
        for s in subnets:
            c.call("vpc", "DeleteSubnet", path={"vpc_id": vpc, "subnet_id": s["id"]})
            gone(c, "vpc", "ShowSubnet", {"subnet_id": s["id"]})
        c.call("vpc", "DeleteVpc", path={"vpc_id": vpc})
        print(f"deleted subnet and VPC {VPC}")
    urn = topic(c, required=False)
    if urn:
        c.call("smn", "DeleteTopic", path={"topic_urn": urn})
        print(f"deleted SMN topic {TOPIC}")


def group(c, name, team):
    return c.call("vpc", "CreateSecurityGroup", body={"security_group": {
        "name": name, "tags": [{"key": "team", "value": team}]}})["security_group"]["id"]


def bind(c, ip, server):
    port = c.call("vpc", "ListPorts", query={"device_id": server})["ports"][0]["id"]
    c.call("vpc", "AssociatePublicips", path={"publicip_id": ip},
           body={"publicip": {"associate_instance_type": "PORT", "associate_instance_id": port}})


def find_vpc(c):
    v = [v for v in c.call("vpc", "ListVpcs")["vpcs"] if v["name"] == VPC]
    return v[0]["id"] if v else None


def find_server(c, name):
    s = [s for s in c.call("ecs", "ListServersDetails", query={"name": name})["servers"] if s["name"] == name]
    if not s:
        fail(f"no server named {name}: run ./stack.py setup first")
    return s[0]["id"]


def find_ip(c):
    ip = [i for i in c.call("vpc", "ListPublicips")["publicips"] if i.get("alias") == "orders-api-ip"]
    if not ip:
        fail("no public IP orders-api-ip: run ./stack.py setup first")
    return ip[0]


def topic(c, required=True):
    t = [t for t in c.call("smn", "ListTopics", query={"name": TOPIC})["topics"] if t["name"] == TOPIC]
    if not t and required:
        fail(f"no SMN topic {TOPIC}: run ./stack.py setup first")
    return t[0]["topic_urn"] if t else None


def field(body, path):
    for k in path.split("."):
        body = body.get(k) if isinstance(body, dict) else None
    return body


def wait(c, service, operation, path, at, value, timeout=180):
    end = time.time() + timeout
    while time.time() < end:
        if field(c.call(service, operation, path=path), at) == value:
            return
        time.sleep(2)
    fail(f"{operation} {path}: {at} is not {value} after {timeout}s")


def gone(c, service, operation, path, timeout=180):
    end = time.time() + timeout
    while time.time() < end:
        if c.request(service, operation, path=path)[0] == 404:
            return
        time.sleep(2)
    fail(f"{operation} {path} is still there after {timeout}s")


if __name__ == "__main__":
    main()
