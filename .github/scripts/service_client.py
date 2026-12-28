#!/usr/bin/env python3
"""Signed requests to an installed WeiStack, for the service checks.

    service_client.py store FILE            makes some things, and notes them in FILE
    service_client.py record FILE STORED    writes down everything there is; STORED is the FILE of store
    service_client.py compare BEFORE AFTER  fails unless AFTER has all of BEFORE
    service_client.py call METHOD PATH [BODY]
    service_client.py waiting ID            prints the hash that an answer to ID must have
    service_client.py approve ID HASH       approves ID over HTTP

It signs with HW_ACCESS_KEY and HW_SECRET_KEY, or, with AGENT_FILE, as that
agent in a session of its own. WEISTACK_URL is http://127.0.0.1:8780 unless
set. {project} in PATH is the project's ID. `call` prints the status, a space
and the body. Records hold hashes and names, never a stored value.
"""
import base64
import datetime
import email.utils
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("WEISTACK_URL", "http://127.0.0.1:8780").rstrip("/")
# No proxy: this talks to WeiStack directly.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def sha(value):
    if not isinstance(value, bytes):
        value = json.dumps(value, sort_keys=True).encode()
    return hashlib.sha256(value).hexdigest()


def send(method, target, body=b"", keys=None, headers=None):
    """Sends one request, signed if there are keys: OBS has a signature of its own."""
    path, _, query = target.partition("?")
    heads = dict(headers or {})
    if body:
        heads.setdefault("Content-Type", "application/json")
    if keys and path.startswith("/obs/"):
        access, secret, _ = keys
        date = email.utils.formatdate(usegmt=True)
        text = f"{method}\n\n{heads.get('Content-Type', '')}\n{date}\n{path.removeprefix('/obs')}"
        signature = base64.b64encode(hmac.new(secret.encode(), text.encode(), hashlib.sha1).digest()).decode()
        heads.update({"Date": date, "Authorization": f"OBS {access}:{signature}"})
    elif keys:
        access, secret, token = keys
        date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        signed = {"host": urllib.parse.urlsplit(BASE).netloc, "x-sdk-date": date}
        heads["X-Sdk-Date"] = date
        if token:
            heads["X-Security-Token"] = signed["x-security-token"] = token
        names = ";".join(sorted(signed))
        pairs = sorted(urllib.parse.parse_qsl(query, keep_blank_values=True))
        canonical = "\n".join([
            method,
            urllib.parse.quote(urllib.parse.unquote(path), safe="/~").rstrip("/") + "/",
            urllib.parse.urlencode(pairs, quote_via=urllib.parse.quote, safe="~"),
            *(f"{n}:{signed[n]}" for n in sorted(signed)), "", names, sha(body)])
        text = f"SDK-HMAC-SHA256\n{date}\n{sha(canonical.encode())}"
        signature = hmac.new(secret.encode(), text.encode(), hashlib.sha256).hexdigest()
        heads["Authorization"] = f"SDK-HMAC-SHA256 Access={access}, SignedHeaders={names}, Signature={signature}"
    request = urllib.request.Request(BASE + target, data=body or None, method=method, headers=heads)
    try:
        with OPENER.open(request, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


class Caller:
    """The administrator, or the agent of AGENT_FILE."""

    project = ""

    def __init__(self):
        if os.environ.get("AGENT_FILE"):
            with open(os.environ["AGENT_FILE"], encoding="utf-8") as f:
                agent = json.load(f)
            self.project = agent["project_id"]
            self.bootstrap = self.keys = (agent["access_key"], agent["secret_key"], "")
            c = self.json("POST", "/sts/v5/agencies/assume", {
                "agency_urn": agent["agency_urn"], "agency_session_name": agent["name"]})["credentials"]
            self.keys = (c["access_key_id"], c["secret_access_key"], c["security_token"])
        else:
            self.keys = (os.environ["HW_ACCESS_KEY"], os.environ["HW_SECRET_KEY"], "")
            self.project = self.json("GET", "/_weistack/services")["project_id"]

    def call(self, method, path, body=None):
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
        return send(method, path.replace("{project}", self.project), body or b"", self.keys)

    def read(self, method, path, body=None):
        status, raw = self.call(method, path, body)
        if not 200 <= status < 300:
            # The body may repeat a value of the request, so it is not shown.
            code = re.search(rb"[A-Za-z]+\.\d{4}", raw)
            sys.exit(f"::error::{method} {path}: {status} {code.group().decode() if code else ''}")
        return raw

    def json(self, method, path, body=None):
        return json.loads(self.read(method, path, body) or b"{}")


def make_vpc(c, name):
    vpc = c.json("POST", "/vpc/v1/{project}/vpcs", {"vpc": {"name": name, "cidr": "10.0.0.0/16"}})["vpc"]["id"]
    for _ in range(100):
        if c.json("GET", "/vpc/v1/{project}/vpcs/" + vpc)["vpc"]["status"] == "OK":
            return vpc
        time.sleep(0.2)
    sys.exit(f"::error::the VPC {name} is not ready after 20 s")


def store(out):
    """Made on the service itself; the rest comes from generate.sh."""
    c = Caller()
    for name in ("upgrade-one", "upgrade-two"):
        make_vpc(c, name)
    c.json("POST", "/smn/v2/{project}/notifications/topics", {"name": "upgrade-topic"})
    c.json("POST", "/kms/v1/{project}/secrets", {"name": "upgrade-secret", "secret_string": os.urandom(24).hex()})
    c.read("PUT", "/obs/upgrade-bucket")
    objects = {"small.bin": os.urandom(100), "large.bin": os.urandom(3 << 20), "a name/with ü.bin": os.urandom(5000)}
    for name, data in objects.items():
        c.read("PUT", "/obs/upgrade-bucket/" + urllib.parse.quote(name), data)
    key = c.json("POST", "/kms/v1.0/{project}/kms/create-key", {"key_alias": "upgrade-key"})["key_info"]["key_id"]
    text = os.urandom(12).hex()
    cipher = c.json("POST", "/kms/v1.0/{project}/kms/encrypt-data", {"key_id": key, "plain_text": text})["cipher_text"]
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"cipher": cipher, "text": sha(text.encode()),
                   "objects": {"upgrade-bucket/" + n: sha(d) for n, d in objects.items()}}, f)


def record(out, stored):
    c = Caller()
    with open(stored, encoding="utf-8") as f:
        stored = json.load(f)
    seen = {}

    # Values first: reading a secret writes when it was last read.
    state = c.json("GET", "/_weistack/state")["resources"]
    for scope, records in state.items():
        kind = scope.rsplit("/", 1)[1]
        for r in records:
            name = r["data"].get("name", r["id"])
            if kind == "obs.bucket":
                for key in objects(c, r["id"]):
                    data = c.read("GET", f"/obs/{r['id']}/{urllib.parse.quote(key)}")
                    seen[f"object {r['id']}/{key}"] = sha(data)
            elif kind == "csms.secret":
                version = c.json("GET", f"/kms/v1/{{project}}/secrets/{name}/versions/latest")["version"]
                seen[f"secret {name}"] = sha(version["secret_string"].encode())
            elif kind == "kps.keypair":
                pair = c.json("POST", "/kms/v3/{project}/keypairs/private-key/export", {"keypair": {"name": name}})
                seen[f"private key {name}"] = sha(pair["keypair"]["private_key"].encode())
    for name, want in stored["objects"].items():
        if seen.get("object " + name) != want:
            sys.exit(f"::error::object {name} does not have the bytes that were stored")
    text = c.json("POST", "/kms/v1.0/{project}/kms/decrypt-data", {"cipher_text": stored["cipher"]})["plain_text"]
    if sha(text.encode()) != stored["text"]:
        sys.exit("::error::the KMS key does not decrypt what it encrypted")

    for scope, records in c.json("GET", "/_weistack/state")["resources"].items():
        kind = scope.rsplit("/", 1)[1]
        for r in records:
            if kind == "csms.secret":
                r["version"], r["data"]["last_used_at"] = 0, 0
            seen[f"record {scope}/{r['id']}"] = sha(r)
    for r in c.json("GET", "/_weistack/inventory?limit=1000")["resources"]:
        seen[f"inventory {r['provider']}/{r['type']}/{r['id']}"] = sha(r)

    events, marker = 0, ""
    while True:
        page = c.json("GET", "/_weistack/audit?limit=1000" + (f"&marker={marker}" if marker else ""))
        for e in page["events"]:
            seen[f"audit {e['seq']}"] = e["hash"]
            events = max(events, e["seq"])
        marker = page.get("next_marker")
        if not marker or not page["events"]:
            break
    seen["audit position"] = events
    with open(out, "w", encoding="utf-8") as f:
        json.dump(seen, f, indent=1, sort_keys=True)
    kinds = {}
    for name in seen:
        kinds[name.split(" ")[0]] = kinds.get(name.split(" ")[0], 0) + 1
    print("recorded", ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())))


def objects(c, bucket):
    """The bucket's keys, or none if it is not the administrator's to read."""
    status, listing = c.call("GET", f"/obs/{bucket}?max-keys=1000")
    if status == 403:
        return []
    listing = listing.decode()
    if "<IsTruncated>true" in listing:
        sys.exit(f"::error::{bucket} has more objects than this check reads")
    return re.findall(r"<Key>(.*?)</Key>", listing)


# What a running WeiStack changes by itself, and what of it may also go.
MOVES = re.compile(r"record _/_/audit\.anchor/|record \S+/((smn|rms)\.delivery|rms\.state)/|audit position$")
GOES = re.compile(r"record \S+/(smn|rms)\.delivery/")


def compare(before, after):
    with open(before, encoding="utf-8") as f:
        before = json.load(f)
    with open(after, encoding="utf-8") as f:
        after = json.load(f)
    wrong = [f"missing: {n}" for n in before if n not in after and not GOES.match(n)]
    wrong += [f"changed: {n}" for n in before if n in after and after[n] != before[n] and not MOVES.match(n)]
    if after["audit position"] <= before["audit position"]:
        wrong.append(f"the audit log went from {before['audit position']} to {after['audit position']}")
    for line in wrong[:40]:
        print(line)
    if wrong:
        sys.exit(f"::error::{len(wrong)} of {len(before)} things are not as they were")
    print(f"all {len(before)} things are as they were; new:", len(set(after) - set(before)))


def main():
    args = sys.argv[1:]
    if args[:1] == ["store"] and len(args) == 2:
        store(args[1])
    elif args[:1] == ["record"] and len(args) == 3:
        record(args[1], args[2])
    elif args[:1] == ["compare"] and len(args) == 3:
        compare(args[1], args[2])
    elif args[:1] == ["call"] and len(args) in (3, 4):
        status, raw = Caller().call(args[1], args[2], args[3].encode() if len(args) == 4 else None)
        print(status, raw.decode(errors="replace"))
    elif args[:1] == ["waiting"] and len(args) == 2:
        print(sha(Caller().read("GET", f"/_weistack/approvals/{args[1]}/details").strip()))
    elif args[:1] == ["approve"] and len(args) == 3:
        Caller().read("POST", f"/_weistack/approvals/{args[1]}/approve", json.dumps({"shown": args[2]}).encode())
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
