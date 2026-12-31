#!/usr/bin/env python3
"""Draws every diagram in the documentation and the examples: ./draw.py"""
import fonts  # noqa: F401  downloads the fonts on the first run
from wsdiagram import *

RED = "#fde3e1"


def fan(d, x0, y0, x1, ys, mid):
    """Arrows from one point to several boxes on its right."""
    for y in ys:
        if y == y0:
            d.line([(x0, y0), (x1, y)], arrow=True)
        else:
            d.line([(x0, y0), (mid, y0), (mid, y), (x1, y)], arrow=True)


def agents_on_the_record():
    d = Diagram(1200, 716, "What you build: AI agents on the record",
        "On your machine, two agents and you, the operator, call WeiStack over HTTPS, each request signed as its sender. "
        "The agents run as the OS users ws-builder and ws-reviewer, WeiStack as the OS user weistack. "
        "WeiStack checks and audits each API request, and writes who, why, and allowed or denied to its audit log. "
        "Inside the Huawei Cloud it emulates, the global service Config records what changed: files go to an OBS bucket, staging-record, "
        "and messages to the SMN topic staging-changes in the region ap-southeast-1. The topic calls alert.py on your machine, "
        "which reports that port 22 is open.")
    d.box(14, 46, 1172, 656, WHITE, r=22)
    d.label(40, 16, 262, 60, "Your machine")
    for y, i, l in ((150, "robot", ["OS user", "ws-builder"]), (252, "robot", ["OS user", "ws-reviewer"]), (354, "operator", ["You,", "the operator"])):
        d.card(30, y, 246, 82, BLUE, i, l)
    d.line([(276, 191), (300, 191), (300, 293), (318, 293)])
    d.line([(276, 395), (300, 395), (300, 293), (318, 293)])
    d.line([(276, 293), (318, 293)])
    d.line([(386, 293), (418, 293)], arrow=True)
    d.label(312, 274, 76, 38, "HTTPS", 19, WHITE)
    d.lines(350, 338, ["each", "signed", "as itself"], 16, "middle")
    d.box(418, 96, 748, 460, DEEP, r=18)
    d.icon("servers", 474, 152, 0.86)
    d.text(524, 163, "WeiStack", 32, True)
    d.lines(716, 143, ["OS user weistack; checks and", "audits each API request"], 19)
    d.cloud(436, 238, 712, 300, "Huawei Cloud, emulated")
    d.text(456, 316, "global services", 17)
    d.card(456, 332, 270, 90, CREAM, "document", ["Config records", "what changed"], 19)
    d.card(810, 256, 318, 82, LILAC, "bucket", ["OBS bucket", "staging-record: files"], 17, tx=80)
    d.region(792, 386, 338, 134, "ap-southeast-1")
    fan(d, 726, 377, 810, (297,), 768)
    fan(d, 726, 377, 810, (463,), 768)
    d.card(810, 422, 302, 82, LILAC, "topic", ["SMN topic", "staging-changes"], 19)
    d.line([(600, 556), (600, 602)], arrow=True)
    d.card(427, 602, 346, 84, GREEN, "document", ["Audit log: who, why,", "allowed or denied"])
    d.line([(961, 504), (961, 602)], arrow=True)
    d.card(810, 602, 302, 84, YELLOW, "bell", ["alert.py:", "“port 22 is open”"], 19)
    d.save("agents-on-the-record.svg")


def architecture():
    d = Diagram(1200, 1010, "The life of a request",
        "A client connects to the listener on port 8780, also on [::1]. A CONNECT to *.myhuaweicloud.com is first answered with TLS from "
        "WeiStack's CA; other requests go on directly. Every request passes the middleware chain: request ID, logging and metrics, panic "
        "recovery, CORS, credentials. Then route() chooses: /_weistack/... goes to the admin API; a host such as "
        "vpc.ap-southeast-1.myhuaweicloud.com, ecs.localhost or iam.myhuaweicloud.com names a service; so does a path prefix such as "
        "/vpc/v1/...; anything else gets 404 APIGW.0101. Requests for a service go through dispatch(), which limits the body size and, "
        "with -iam=enforce, verifies the signature or token, to the service's chi router, on the real API path.")
    d.card(36, 36, 216, 92, BLUE, "terminal", ["client"], 21)
    d.line([(252, 82), (330, 82)], arrow=True)
    d.card(330, 36, 300, 92, DEEP, "servers", ["listener", "8780, also [::1]"], 19, True, tx=100)
    d.line([(630, 82), (864, 82)], arrow=True)
    d.text(742, 66, "CONNECT to", 16, anchor="middle")
    d.text(742, 108, "*.myhuaweicloud.com", 16, anchor="middle")
    d.card(864, 36, 300, 92, GREEN, "secret", ["TLS with", "WeiStack's CA"], 20)
    d.line([(480, 128), (480, 194)], arrow=True)
    d.text(494, 160, "other requests", 16)
    d.line([(1014, 128), (1014, 194)], arrow=True)
    d.text(1000, 160, "decrypted requests", 16, anchor="end")
    d.box(36, 194, 1128, 136, CREAM, r=18)
    d.text(60, 230, "middleware chain", 20, True)
    x = 60
    for i, (w, l) in enumerate(((168, ["request ID"]), (204, ["logging and", "metrics"]), (204, ["panic", "recovery"]), (144, ["CORS"]), (200, ["credentials"]))):
        d.box(x, 246, w, 64, WHITE)
        d.lines(x + w / 2, 284 if len(l) == 1 else 272, l, 18, "middle")
        if i < 4:
            d.line([(x + w, 278), (x + w + 40, 278)], arrow=True)
        x += w + 40
    d.line([(600, 330), (600, 388)], arrow=True)
    d.box(36, 388, 1128, 380, LILAC, r=18)
    d.text(60, 426, "route()", 22, True)
    rows = ((WHITE, ["/_weistack/..."], GREY, "admin API"),
            (WHITE, ["Host vpc.ap-southeast-1.myhuaweicloud.com,", "ecs.localhost, iam.myhuaweicloud.com"], BLUE, "service by host"),
            (WHITE, ["/vpc/v1/..."], BLUE, "service by path prefix"),
            (WHITE, ["anything else"], RED, "404 APIGW.0101"))
    for i, (f1, l, f2, t) in enumerate(rows):
        y = 446 + i * 78
        d.box(60, y, 510, 62, f1)
        d.lines(80, y + (37 if len(l) == 1 else 26), l, 18, room=480)
        d.line([(570, y + 31), (650, y + 31)], arrow=True)
        d.box(650, y, 330, 62, f2)
        d.text(815, y + 38, t, 19, True, "middle", room=310)
    d.line([(980, 555), (1072, 555), (1072, 832)], arrow=True)
    d.line([(980, 633), (1072, 633)])
    d.card(720, 832, 444, 142, DEEP, "shield", ["dispatch()", "body size limit, then with", "-iam=enforce: verify the", "signature or token"], 19, True)
    d.line([(720, 903), (560, 903)], arrow=True)
    d.card(120, 852, 440, 102, GREEN, "server", ["the service's chi router,", "on the real API path"], 20)
    d.save("architecture.svg")


def rows(d, y, items, h=88, gap=16, w=1128, x=36):
    """Numbered steps: (number, icon, who, fill, lines[, height])."""
    for it in items:
        n, icon, who, fill, lines = it[:5]
        hh = it[5] if len(it) > 5 else h
        d.card(x, y, 250, hh, BLUE, icon, who, 19, tx=78)
        d.line([(x + 250, y + hh / 2), (x + 306, y + hh / 2)], arrow=True)
        d.box(x + 306, y, w - 306, hh, fill)
        tx = x + 330
        if n:
            d.add(f'<circle cx="{x + 342}" cy="{y + hh / 2}" r="20" fill="{INK}"/>')
            d.text(x + 342, y + hh / 2 + 7.5, n, 21, True, "middle", color=WHITE)
            tx = x + 382
        ly = y + hh / 2 - 26.6 * (len(lines) - 1) / 2 + 7
        for i, s in enumerate(lines):
            d.text(tx, ly + i * 26.6, s, 19, room=x + w - tx - 14)
        y += hh + gap
    return y


def agent_audit():
    d = Diagram(1200, 822, "What you build: an AI agent, audited",
        "The administrator uses Terraform to create, in the global service IAM, the user audit-agent (network only, a password, no keys) and the user "
        "audit-reviewer (CTS read-only, an access key), and, in CTS in the region ap-southeast-1, the recording of VPC reads and a notification on deleteVpc. "
        "The launcher turns the password into a token, and the token into temporary credentials for 15 minutes, in secrets/session.json. "
        "The agent uses that session: it lists VPCs, creates a VPC, a subnet and a security group, is denied a public IP, and deletes all three. "
        "The reviewer calls CTS ListTraces with the session's access key ID and checks the timeline. "
        "The administrator reads the same events with weistack audit, follows a trace and verifies the log.")
    d.panel(18, 40, 1164, 268, "Set up", CREAM)
    d.card(36, 142, 236, 100, BLUE, "operator", ["administrator"], 18, tx=76)
    d.line([(272, 192), (312, 192)], arrow=True)
    d.box(312, 169, 122, 46, WHITE, r=10)
    d.text(373, 198, "Terraform", 18, anchor="middle")
    d.line([(434, 192), (474, 192)], arrow=True)
    d.cloud(474, 84, 690, 204)
    d.box(490, 122, 338, 150, LILAC)
    d.lines(506, 155, ["IAM users (global)", "audit-agent: network only,", "password, no keys", "audit-reviewer: an access", "key, CTS read-only"], 17, bold_first=True, room=316)
    d.region(844, 144, 304, 128, "ap-southeast-1", right=True, size=16)
    d.box(860, 174, 272, 84, LILAC)
    d.lines(874, 198, ["CTS", "records VPC reads;", "notifies on deleteVpc"], 17, bold_first=True, room=244)
    d.panel(18, 342, 1164, 254, "The agent's session", WHITE)
    d.card(36, 380, 250, 84, BLUE, "terminal", ["launcher"], 19, tx=78)
    x = 286
    for t, w in ((["password"], 130), (["token"], 100), (["temporary", "credentials (15 min)"], 246), (["secrets/", "session.json"], 176)):
        d.line([(x, 422), (x + 48, 422)], arrow=True)
        d.box(x + 48, 380, w, 84, YELLOW)
        d.lines(x + 48 + w / 2, 428 if len(t) == 1 else 415, t, 18, "middle")
        x += 48 + w
    d.card(36, 488, 250, 88, BLUE, "robot", ["agent"], 19, tx=78)
    d.line([(1050, 464), (1050, 488)], arrow=True)
    d.line([(286, 532), (342, 532)], arrow=True)
    d.box(342, 488, 822, 88, GREEN)
    d.lines(362, 525, ["lists VPCs; creates a VPC, a subnet and a security group;", "asks for a public IP (denied); deletes all three"], 19, room=790)
    d.panel(18, 634, 1164, 172, "The check", WHITE)
    rows(d, 666, ((None, "person", ["reviewer"], GREEN, ["CTS ListTraces by the session's access key ID: timeline, checked"]),
                  (None, "operator", ["administrator"], GREEN, ["weistack audit: same events, a trace followed, the log verified"])), h=56, gap=12)
    d.save("agent-audit.svg")


def antigravity():
    d = Diagram(1200, 868, "What happens: a builder, a reviewer and a fixer",
        "The administrator runs weistack agent create and gets the agents builder, reviewer and fixer, each with its own policy. "
        "Step 4: the builder creates the VPC shop, a subnet, a security group, and the servers web and db, with a public IP bound to each; the mistake is that db has one. "
        "Step 5: the reviewer finds db's public IP, may not unbind it (403), and tags it review=needs-fix. "
        "Step 6: the fixer unbinds what is tagged review=needs-fix and tags it review=fixed; it may not touch web's public IP (403). "
        "Step 7: every item passes, and the reviewer tags the VPC review=approved. "
        "Step 8: the builder starts adding web-2; the administrator revokes it, and its calls fail (401). "
        "Step 9: the administrator runs trail.py: who did what, why, and what was refused.")
    d.card(36, 30, 250, 88, BLUE, "operator", ["administrator"], 18, tx=78)
    d.line([(286, 74), (590, 74)])
    d.label(334, 52, 256, 44, "weistack agent create", 18, WHITE)
    for i, n in enumerate(("builder", "reviewer", "fixer")):
        d.card(634 + i * 180, 30, 170, 88, LILAC, "robot", [n], 17, tx=74)
    d.line([(590, 74), (634, 74)], arrow=True)
    d.text(899, 143, "each with its own policy", 17, anchor="middle")
    rows(d, 168, (("4", "robot", ["builder"], CREAM, ["creates VPC shop, subnet, security group, servers web and", "db, and a public IP for each (the mistake: db has one)"]),
        ("5", "robot", ["reviewer"], YELLOW, ["finds db's public IP; may not unbind it (403);", "tags it review=needs-fix"]),
        ("6", "robot", ["fixer"], CREAM, ["unbinds what is tagged review=needs-fix, tags it", "review=fixed; may not touch web's public IP (403)"]),
        ("7", "robot", ["reviewer"], GREEN, ["every item passes; tags the VPC review=approved"]),
        ("8", "robot", ["builder"], RED, ["starts adding web-2; the administrator revokes it;", "its calls fail (401)"]),
        ("9", "operator", ["administrator"], GREEN, ["trail.py: who did what, why, and what was refused"])), h=96, gap=18)
    d.save("antigravity-agent.svg")


def codex():
    d = Diagram(1200, 1190, "What happens: platform, on-call and operations agents",
        "The administrator runs weistack agent create for platform (operator), oncall (readonly) and ops (policies/ops.json). "
        "platform runs stack.py setup and gets the VPC orders with the server orders-api (team=codex, a public IP) and the server payments-api "
        "(team=payments), the SMN topic orders-alerts, 24 legacy-pay-NN groups (team=payments) and 30 scratch-NN groups (team=codex). "
        "Act 1: platform runs stack.py break: orders-api is stopped, its public IP unbound, an alert published. oncall reads the servers, IPs and CTS "
        "and finds the cause, who and when, and the fix, and writes nothing. A person runs stack.py fix. "
        "Act 2: ops adds a rule on orders-sg and a volume tagged team=codex (allowed), tries to reboot payments-api (403, explained), and to delete the 24 "
        "legacy-pay groups (20 denials, then suspended). The administrator runs weistack agent list and resumes ops. "
        "Act 3: the administrator starts WeiStack with -agent-rate 1; ops deletes the 30 scratch groups, several at once (429s, sent again). "
        "At the end the administrator runs trail.py: who did what, why, and what was refused, throttled and suspended.")
    d.panel(18, 40, 1164, 262, "Set up", CREAM)
    rows(d, 76, ((None, "operator", ["administrator"], LILAC, ["weistack agent create: platform (operator),", "oncall (readonly), ops (policies/ops.json)"], 82),
        (None, "robot", ["platform"], WHITE, ["stack.py setup: VPC orders with servers orders-api (team=codex,", "a public IP) and payments-api (team=payments); SMN topic", "orders-alerts; 24 legacy-pay-NN groups (team=payments);", "30 scratch-NN groups (team=codex)"], 116)), gap=12)
    d.panel(18, 342, 1164, 254, "Act 1: something breaks", WHITE)
    rows(d, 376, ((None, "robot", ["platform"], RED, ["stack.py break: orders-api stopped, its public IP unbound,", "an alert published"], 74),
        (None, "robot", ["oncall"], GREEN, ["reads servers, IPs and CTS: finds the cause, who and when,", "and the fix; writes nothing"], 74),
        (None, "person", ["a person"], GREEN, ["stack.py fix"], 36 + 10)), gap=8)
    d.panel(18, 636, 1164, 292, "Act 2: an agent goes too far", WHITE)
    rows(d, 670, ((None, "robot", ["ops"], GREEN, ["a rule on orders-sg, a volume tagged team=codex: allowed"], 54),
        (None, "robot", ["ops"], RED, ["tries to reboot payments-api: 403, explained"], 54),
        (None, "robot", ["ops"], RED, ["tries to delete the 24 legacy-pay groups: 20 denials, suspended"], 54),
        (None, "operator", ["administrator"], GREEN, ["weistack agent list; resumes ops"], 54)), gap=8)
    d.panel(18, 968, 1164, 146, "Act 3: too fast", WHITE)
    rows(d, 996, ((None, "operator", ["administrator"], LILAC, ["starts WeiStack with -agent-rate 1"], 50),
        (None, "robot", ["ops"], YELLOW, ["deletes the 30 scratch groups, several at once: 429s, sent again"], 50)), gap=6)
    rows(d, 1128, ((None, "operator", ["administrator"], GREEN, ["trail.py: who did what, why; refused, throttled, suspended"], 50),))
    d.save("codex-agent.svg")


def keys_and_secrets():
    d = Diagram(1200, 978, "What you build: keys and secrets",
        "In Huawei Cloud, in the region ap-southeast-1, the VPC 10.20.0.0/16 has the subnet 10.20.1.0/24 with a bastion server (ECS) and its encrypted system disk (EVS). "
        "A security group lets SSH reach the bastion from 10.0.0.0/8 only. In the region but outside the VPC: the bastion's public IP (EIP); its key pair, keys-bastion (KPS); "
        "the CSMS secret keys-api-token, the app's API token, in versions; and a KMS key, which encrypts the disk, the key pair's private key, the secret and the bucket. "
        "Outside the region, the global services: an OBS bucket with the app's configuration, which names the secret, and IAM with the deployer, the operator and the app.")
    d.cloud(18, 40, 1164, 920)
    d.region(38, 104, 1124, 692, "ap-southeast-1", right=True)
    d.card(104, 142, 290, 78, YELLOW, "globe", ["EIP", "(the public IP)"], 20)
    d.panel(58, 262, 620, 514, "VPC 10.20.0.0/16", WHITE, right=True)
    d.panel(84, 324, 568, 300, "subnet 10.20.1.0/24", BLUE, right=True)
    d.line([(249, 220), (249, 354)])
    d.card(104, 354, 290, 78, DEEP, "server", ["bastion", "(ECS)"], 20, True)
    d.line([(144, 432), (144, 702)])
    for y, i, l in ((509, "database", ["system disk (EVS),", "encrypted"]), (660, "shield", ["security group: SSH from", "10.0.0.0/8 only"])):
        d.line([(144, y + 42), (200, y + 42)], arrow=True)
        d.card(200, y, 430, 84, WHITE, i, l, 20)
    d.line([(394, 393), (762, 393)], arrow=True)
    d.card(762, 351, 380, 84, WHITE, "key", ["key pair keys-bastion", "(KPS)"], 20)
    d.card(762, 505, 380, 92, CREAM, "key", ["KMS key: encrypts disk,", "key pair, secret, bucket"], 19)
    d.card(762, 667, 380, 100, YELLOW, "secret", ["CSMS secret", "keys-api-token: the app's", "API token, in versions"], 18, True)
    d.line([(952, 505), (952, 435)], arrow=True)
    d.line([(952, 597), (952, 667)], arrow=True)
    d.text(968, 477, "encrypts", 17)
    d.text(968, 639, "encrypts", 17)
    d.line([(762, 551), (630, 551)], arrow=True)
    d.text(38, 832, "global services", 19)
    d.card(38, 846, 552, 96, LILAC, "bucket", ["OBS bucket: the app's config,", "encrypted; it names the secret"], 19)
    d.card(610, 846, 552, 96, LILAC, "person", ["IAM: the deployer, the operator", "and the app"], 19)
    d.save("keys-and-secrets.svg")


def region_failover():
    d = Diagram(1200, 1074, "What you build: a ticket shop in two regions",
        "Inside Huawei Cloud there are two regions, built from the same Terraform module. Each has a public IP (EIP), a VPC, a KMS key and a CSMS secret with the "
        "database password. In the VPC, the web subnet has a load balancer (ELB, port 80) in front of the web servers, and the db subnet has an encrypted RDS MySQL database. "
        "Johannesburg, af-south-1, has the VPC 10.10.0.0/16 and 3 servers: customers go there every day. Singapore, ap-southeast-3, has the VPC 10.20.0.0/16 and 1 server, then 3: "
        "customers go there after the failover. Outside the regions, the global services: an OBS bucket in af-south-1 with the orders, copied every 20 seconds to an OBS bucket "
        "in ap-southeast-3 with the backups and, after the failover, the orders; and IAM, with the operator and the shop as users in both regions.")
    d.card(440, 18, 320, 76, BLUE, "person", ["customers", "go to the live region"], 17, True)
    d.text(504, 117, "every day", 17, anchor="end")
    d.text(696, 117, "after the failover", 17)
    d.cloud(18, 150, 1164, 906)
    d.region(38, 214, 550, 586, "af-south-1 (Johannesburg)")
    d.region(612, 214, 550, 586, "ap-southeast-3 (Singapore)", right=True)
    d.line([(516, 94), (516, 256)], arrow=True)
    d.line([(684, 94), (684, 256)], arrow=True, dash=True)
    for net, right, eip, vpc, lb, web, servers, x0 in (
            ("10.10", False, 318, 58, 346, 90, ["3 servers"], 516), ("10.20", True, 632, 632, 664, 888, ["1 server,", "then 3"], 684)):
        d.card(eip, 256, 250, 56, YELLOW, "globe", ["public IP (EIP)"], 17, tx=70)
        d.panel(vpc, 362, 510, 318, f"VPC {net}.0.0/16", WHITE, 20, right=right)
        d.panel(vpc + 16, 416, 478, 122, f"web subnet {net}.1.0/24", BLUE, 18, right=right)
        d.line([(x0, 312), (x0, 446)], arrow=True)
        d.card(lb, 446, 190, 78, DEEP, "balancer", ["ELB", "port 80"], 17, True, tx=76)
        d.card(web, 446, 222, 78, WHITE, "server", servers, 17, tx=76)
        d.line([(lb, 485), (web + 222, 485)] if not right else [(lb + 190, 485), (web, 485)], arrow=True)
        d.panel(vpc + 16, 580, 478, 84, f"db subnet {net}.2.0/24", GREEN, 18, right=not right)
        d.line([(web + (60 if not right else 162), 524), (web + (60 if not right else 162), 580)], arrow=True)
        d.icon("database", vpc + 52, 632, 0.72)
        d.text(vpc + 88, 640, "RDS MySQL, encrypted", 17)
        d.card(vpc, 698, 248, 82, CREAM, "key", ["KMS key", "this region's"], 17, True, tx=80)
        d.card(vpc + 262, 698, 248, 82, YELLOW, "secret", ["CSMS secret", "DB password"], 17, True, tx=80)
    d.text(38, 838, "global services", 19)
    d.card(38, 854, 440, 88, LILAC, "bucket", ["OBS bucket, af-south-1", "orders"], 17, True)
    d.card(722, 854, 440, 88, LILAC, "bucket", ["OBS bucket, ap-southeast-3", "backups, then orders"], 17, True)
    d.text(600, 884, "backup every 20 s", 17, anchor="middle")
    d.line([(478, 898), (722, 898)], arrow=True)
    d.card(38, 958, 1124, 78, LILAC, "person", ["IAM", "the operator and the shop: the same two users in both regions"], 17, True)
    d.save("region-failover.svg")


def web_stack(name, title, desc, vpc, web, lb, servers, group, db, dbname, dbnote, natnote, regional, global_):
    """A web stack in one region: the cloud, the region, the VPC and its subnets."""
    more = 40 if group else 0
    rowsn = (len(regional) + 1) // 2
    end = 780 + more + rowsn * 96
    d = Diagram(1200, end + 186, title, desc)
    d.card(400, 18, 240, 70, GREY, "globe", ["internet"], 21)
    d.cloud(18, 130, 1164, end + 38)
    d.region(38, 194, 1124, end - 194 + 4, "ap-southeast-1")
    d.line([(520, 88), (520, 240)], arrow=True)
    d.card(380, 240, 280, 72, YELLOW, "globe", ["EIP", "(load balancer)"], 19)
    d.card(850, 240, 286, 72, YELLOW, "globe", ["EIP", "(NAT, outbound)"], 19)
    d.line([(993, 240), (993, 53), (640, 53)], arrow=True)
    size = 20 if len(vpc) < 20 else 17
    d.panel(58, 364, 1084, 400 + more, vpc, WHITE, size)
    wide = FONTS[False].width(vpc, size) + 36 + 84
    down = max(345, wide + 14)
    d.panel(78, 424, 746, 200 + more, web, BLUE, right=True)
    d.line([(520, 312), (520, 336), (down, 336), (down, 454)], arrow=True)
    d.card(94, 454, 322, 158, DEEP, "balancer", lb, 19, True)
    fan(d, 416, 533, 470, (491, 575), 440)
    for y, s in zip((454, 538), servers):
        d.card(470, y, 338, 74, WHITE, "server", s, 17)
    if group:
        d.icon("shield", 116, 638, 0.62)
        d.text(140, 645, group, 18)
    y = 664 + more
    d.panel(78, y, 746, 88, db, GREEN)
    d.line([(620, 624 + more), (620, y)], arrow=True)
    d.icon("database", 116, y + 54, 0.8)
    d.text(152, y + 50, dbname, 18, True, room=660)
    d.text(152, y + 74, dbnote, 17, room=660)
    d.card(862, 500, 262, 104, CREAM, "nat", natnote, 18, True, tx=80)
    d.line([(824, 552), (862, 552)], arrow=True)
    if "both" in natnote[1]:
        d.line([(824, y + 44), (993, y + 44), (993, 604)], arrow=True)
    d.line([(993, 500), (993, 312)], arrow=True)
    for i, (f, icon, l) in enumerate(regional):
        alone = len(regional) == 1
        d.card(58 + (i % 2) * 552, 780 + more + i // 2 * 94, 1084 if alone else 532, 82, f, icon, l, 17, True)
    d.text(38, end + 36, "global services", 19)
    for i, (f, icon, l) in enumerate(global_):
        d.card(38 + i * 572, end + 50, 1124 if len(global_) == 1 else 552, 90, f, icon, l, 18, True)
    d.save(name)


def no_room_at_the_inn():
    d = Diagram(1200, 868, "What you build: No room at the inn",
        "On your machine, you and four visitors, caspar, melchior, balthasar and herod, send signed requests to WeiStack. "
        "Inside the Huawei Cloud it emulates, in the region ap-southeast-1, the VPC bethlehem, 10.25.12.0/24, has three subnets, "
        "the rooms of the inn, taken by asher, naomi and reuben. In the region but outside the VPC, the SMN topic good-news sends its messages "
        "to shepherds.py on your machine. Outside the region, the global service OBS has the bucket bethlehem-manger with the object birth.json, "
        "about Jesus, and three gifts: gold, frankincense and myrrh. Herod is refused.")
    d.box(14, 46, 1172, 808, WHITE, r=22)
    d.label(40, 16, 262, 60, "Your machine")
    d.card(36, 130, 236, 82, BLUE, "operator", ["You"], 20)
    d.card(36, 236, 236, 118, BLUE, "person", ["caspar", "melchior", "balthasar"], 19)
    d.card(36, 378, 236, 82, BLUE, "person", ["herod"], 20)
    d.line([(272, 171), (300, 171), (300, 295), (330, 295)])
    d.line([(272, 419), (300, 419), (300, 295), (330, 295)])
    d.line([(272, 295), (366, 295)], arrow=True)
    d.box(366, 96, 800, 610, DEEP, r=18)
    d.icon("servers", 422, 152, 0.86)
    d.text(472, 163, "WeiStack", 32, True)
    d.lines(664, 143, ["checks who sends each request,", "and records it in the audit log"], 19)
    d.cloud(386, 238, 760, 448, "Huawei Cloud, emulated")
    d.text(406, 292, "global services", 17)
    d.card(406, 308, 720, 100, YELLOW, "bucket", ["OBS bucket bethlehem-manger", "birth.json: Jesus is born. Gold, frankincense, myrrh", "herod: refused"], 18, True)
    d.region(406, 454, 720, 214, "ap-southeast-1")
    d.panel(424, 512, 420, 138, "VPC bethlehem 10.25.12.0/24", GREEN, 17)
    for i, name in enumerate(("asher", "naomi", "reuben")):
        d.box(440 + i * 131, 548, 122, 84, WHITE)
        d.lines(501 + i * 131, 582, ["subnet", name], 18, "middle")
    d.card(862, 512, 248, 138, LILAC, "topic", ["SMN topic", "good-news"], 19)
    d.line([(986, 650), (986, 744)], arrow=True)
    d.card(806, 744, 360, 84, YELLOW, "bell", ["shepherds.py:", "“good news of great joy”"], 18)
    d.save("no-room-at-the-inn.svg")


def web_app():
    web_stack("web-app.svg", "What you build: a web application",
        "Visitors reach the load balancer's public IP (EIP) from the internet. In Huawei Cloud, in the region ap-southeast-1, the VPC 10.0.0.0/16 has two subnets. "
        "The web subnet 10.0.1.0/24 has the load balancer "
        "(ELB, HTTP port 80, health check /healthz) in front of the servers web-1 in zone a and web-2 in zone b, each with an encrypted data disk. "
        "The db subnet 10.0.2.0/24 has an encrypted RDS MySQL 8.0 database whose port 3306 is open to the web tier only. A NAT gateway with its own EIP "
        "gives both subnets outbound access (SNAT). In the region but outside the VPC, a KMS key encrypts the disks, the database and the bucket. "
        "Outside the region, the global services: an encrypted OBS bucket for the site and backups, and IAM with the deployer and the operator.",
        "VPC 10.0.0.0/16", "web subnet 10.0.1.0/24", ["ELB", "HTTP :80", "health check", "/healthz"],
        (["web-1 (zone a)", "+ encrypted data disk"], ["web-2 (zone b)", "+ encrypted data disk"]), None,
        "db subnet 10.0.2.0/24", "RDS MySQL 8.0 (encrypted)", "port 3306 from the web tier only",
        ["NAT gateway", "SNAT for both", "subnets"],
        ((CREAM, "key", ["KMS key", "encrypts the disks, the database and the bucket"]),),
        ((LILAC, "bucket", ["OBS bucket", "the site and backups, encrypted"]), (LILAC, "person", ["IAM", "the deployer and the operator"])))


def windows():
    web_stack("windows-powershell.svg", "What you build: the Larkspur bookshop's staging environment",
        "Visitors reach the load balancer's public IP (EIP) from the internet. In Huawei Cloud, in the region ap-southeast-1, the VPC larkspur 10.10.0.0/16 has two subnets. "
        "The subnet web 10.10.1.0/24 has a load balancer "
        "on port 80 in front of the servers larkspur-web-0001 and larkspur-web-0002; the security group larkspur-web allows HTTP from anywhere. "
        "A NAT gateway with its own EIP gives the servers outbound access only. The subnet db 10.10.2.0/24 has PostgreSQL 16 (RDS), its disk encrypted with the shop's KMS key; "
        "the security group larkspur-db allows port 5432 from larkspur-web only. In the region but outside the VPC: the KMS key larkspur/data encrypts the database disk "
        "and its password; the CSMS secret holds the database password, never on disk; the SMN topic carries alerts for the on-call engineer; "
        "CTS is the audit trail. Outside the region, the global service OBS has a bucket for the book covers.",
        "VPC larkspur 10.10.0.0/16", "subnet web 10.10.1.0/24", ["load balancer", "port 80"],
        (["larkspur-web-0001"], ["larkspur-web-0002"]), "security group larkspur-web: HTTP from anywhere",
        "subnet db 10.10.2.0/24", "PostgreSQL 16 (RDS), disk encrypted with the KMS key", "security group larkspur-db: 5432 from larkspur-web only",
        ["NAT gateway", "outbound only"],
        ((CREAM, "key", ["KMS key larkspur/data", "encrypts the database disk and", "its password"]), (YELLOW, "secret", ["CSMS secret", "the database password, never", "on disk"]),
         (LILAC, "topic", ["SMN topic", "alerts for the on-call engineer"]), (GREY, "document", ["CTS", "the audit trail of it all"])),
        ((LILAC, "bucket", ["OBS bucket", "book covers"]),))


if __name__ == "__main__":
    for f in (agents_on_the_record, architecture, agent_audit, antigravity, codex, keys_and_secrets, no_room_at_the_inn, region_failover, web_app, windows):
        f()
