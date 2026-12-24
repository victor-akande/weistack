#!/usr/bin/env python3
"""The team's alert: a webhook that SMN calls with the changes Config
records. It raises an alert when a security group lets everyone in, and
says when the group is closed again.

    ./alert.py [-port 9000] [-log alerts.jsonl]

It needs WEISTACK and WEISTACK_CA (as cloud.py does) and no keys: SMN
signs each message, and alert.py acts only on one whose signature it has
checked. Alerts go to stdout, and to the log as one JSON object per line.
"""
import argparse
import base64
import http.server
import json
import os
import socketserver
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request

EVERYONE = ("0.0.0.0/0", "::/0")
SIGNED = {
    "Notification": ("message", "message_id", "subject", "timestamp", "topic_urn", "type"),
    "SubscriptionConfirmation": ("message", "message_id", "subscribe_url", "timestamp", "topic_urn", "type"),
}
open_groups = {}  # a group's ID -> the open rules last seen


def fetch(link):
    """GETs a link from a message. Only its path and query are used: the
    address, and the CA that must prove it, are ours, so a message cannot
    send us anywhere else."""
    u = urllib.parse.urlsplit(link)
    ctx = ssl.create_default_context(cafile=os.environ["WEISTACK_CA"])
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
    url = os.environ["WEISTACK"].rstrip("/") + u.path + (f"?{u.query}" if u.query else "")
    with opener.open(url, timeout=10) as r:
        return r.read()


def signed_by_smn(m):
    """Checks a message's signature with SMN's certificate, using openssl."""
    if m.get("type") not in SIGNED:
        return False
    text = "".join(f"{k}\n{m[k]}\n" for k in SIGNED[m["type"]] if m.get(k))
    with tempfile.TemporaryDirectory() as d:
        def path(name, data):
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
            return f.name
        try:
            cert = path("cert.pem", fetch(m["signing_cert_url"]))
        except urllib.error.HTTPError:
            return False  # not a certificate of SMN's
        key = subprocess.run(["openssl", "x509", "-in", cert, "-pubkey", "-noout"], capture_output=True, check=True)
        return subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", path("key.pem", key.stdout),
             "-signature", path("signature", base64.b64decode(m["signature"])), path("text", text.encode())],
            capture_output=True, check=False).returncode == 0


def rules_open_to_everyone(group):
    rules = (group.get("properties") or {}).get("securityGroupRules") or []
    return [r for r in rules if r["direction"] == "ingress" and r["action"] == "allow"
            and r.get("remoteIpPrefix") in EVERYONE]


def on_change(change, say):
    """Handles one ResourceChanged notification from Config."""
    group = change["detail"]["resource"]
    if (group["provider"], group["type"]) != ("vpc", "securityGroups"):
        return
    deleted = change["detail"]["event_type"] == "DELETE"
    rules = [] if deleted else rules_open_to_everyone(group)
    was_open = group["id"] in open_groups
    if rules:
        open_groups[group["id"]] = rules
        for r in rules:
            say("ALERT", group, port=r.get("multiport") or "all", source=r["remoteIpPrefix"], rule_id=r["id"])
    elif was_open:
        del open_groups[group["id"]]
        say("CLOSED", group)


def make_handler(log):
    def say(kind, group, **more):
        line = {"alert": kind, "group_id": group["id"], "group_name": group["name"], **more}
        text = f"{kind}  security group {group['name']}"
        if more:
            text += f": port {more['port']} is open to {more['source']}"
        print(text, flush=True)
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            status = 204
            try:
                m = json.loads(raw)
                if not signed_by_smn(m):
                    status = 403
                    print("ignored a message SMN did not sign", flush=True)
                elif m["type"] == "SubscriptionConfirmation":
                    fetch(m["subscribe_url"])
                    print("subscription confirmed", flush=True)
                else:
                    change = json.loads(m["message"])
                    if change.get("notification_type") == "ResourceChanged":
                        on_change(change, say)
            except Exception as e:  # SMN sends a message again when the answer is not 2xx
                status = 500
                print(f"cannot handle a message: {type(e).__name__}: {e}", flush=True)
            self.send_response(status)
            self.end_headers()

        def log_message(self, *_):
            pass

    return Handler


class Server(http.server.ThreadingHTTPServer):
    def server_bind(self):
        # http.server looks this machine's name up in DNS here, which can
        # take many seconds on macOS. Nothing needs the name.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-port", type=int, default=9000)
    p.add_argument("-log", default="alerts.jsonl")
    a = p.parse_args()
    server = Server(("127.0.0.1", a.port), make_handler(a.log))
    print(f"waiting for SMN on http://127.0.0.1:{server.server_port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("stopped")


if __name__ == "__main__":
    main()
