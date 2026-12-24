#!/usr/bin/env python3
"""Sends one signed request to the cloud and prints the response, or tells
who came to the manger.

    night.py [-as NAME] METHOD SERVICE PATH [BODY]
    night.py who-came

    night.py GET vpc '/v1/{project}/vpcs'
    night.py -as caspar PUT obs /bethlehem-manger/gifts/gold 'Gold, for a king'

Without -as, the request is the administrator's, with the keys in the
environment. With it, night.py starts a session as the agent NAME, from
its agent file in state/agents, and signs with that session's temporary
credentials. A BODY that starts with @ names a file to read it from.

The signing is cloud.py's, from the agents-on-the-record example.
"""
import base64
import email.utils
import hashlib
import hmac
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "agents-on-the-record"))
sys.dont_write_bytecode = True
import cloud  # noqa: E402


def start_session(name):
    """Swaps the agent's own key for a pass that expires (STS AssumeAgency)."""
    try:
        agent = json.loads((HERE / "state" / "agents" / f"{name}.json").read_text())
    except FileNotFoundError:
        sys.exit(f"night.py: {name} has no pass")
    os.environ["HW_ACCESS_KEY"], os.environ["HW_SECRET_KEY"] = agent["access_key"], agent["secret_key"]
    status, raw = cloud.request("POST", "sts", "/v5/agencies/assume", json.dumps({
        "agency_urn": agent["agency_urn"], "agency_session_name": name, "duration_seconds": agent["ttl_seconds"]}))
    if status >= 300:
        sys.exit(f"night.py: {name} gets no pass: {status} {raw.decode(errors='replace')}")
    return json.loads(raw)["credentials"]


def as_visitor(credentials, method, path, body):
    """An OBS request with temporary credentials: the token is signed too."""
    data = (body or "").encode()
    ctype = "text/plain" if data else ""
    date, token = email.utils.formatdate(usegmt=True), credentials["security_token"]
    to_sign = f"{method}\n\n{ctype}\n{date}\nx-obs-security-token:{token}\n{path}"
    signature = base64.b64encode(hmac.new(
        credentials["secret_access_key"].encode(), to_sign.encode(), hashlib.sha1).digest()).decode()
    headers = {"Date": date, "x-obs-security-token": token,
               "Authorization": f"OBS {credentials['access_key_id']}:{signature}"}
    if ctype:
        headers["Content-Type"] = ctype
    request = urllib.request.Request(f"{cloud.setting('WEISTACK')}/obs{path}", data=data or None,
                                     method=method, headers=headers)
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def who_came():
    """What the audit log says of every visitor to the manger, oldest first."""
    status, raw = cloud.request("GET", "_weistack", "/audit?kind=api&limit=1000")
    if status >= 300:
        sys.exit(f"night.py: {status} {raw.decode(errors='replace')}")
    for e in sorted(json.loads(raw)["events"], key=lambda e: e["seq"]):
        if not e["op"].get("path", "").startswith("/obs/bethlehem-manger") or "agency_name" not in e["actor"]:
            continue
        decision = e["decision"]
        why = f" by the statement {decision['statement']}" if decision.get("statement") else ""
        print(f"{e['time'][11:19]}  {e['actor']['session_name']:<10} {e['op']['method']:<6} "
              f"{e['op']['path'][len('/obs/'):]:<37} {decision['outcome']}{why}")


def main():
    args = sys.argv[1:]
    if args == ["who-came"]:
        return who_came()
    name = args[1] if args[:1] == ["-as"] and len(args) > 1 else None
    args = args[2:] if name else args
    if len(args) not in (3, 4):
        sys.exit(__doc__)
    method, service, path, body = (args + [None])[:4]
    if body and body.startswith("@"):
        body = pathlib.Path(body[1:]).read_text(encoding="utf-8")
    if name and service != "obs":
        sys.exit("night.py: -as is for obs requests")
    if name:
        status, raw = as_visitor(start_session(name), method, path, body)
    else:
        status, raw = cloud.request(method, service, path, body)
    text = raw.decode(errors="replace")
    try:
        text = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
    except ValueError:
        pass
    if status >= 300:
        sys.exit(f"{status} {text}")
    if text:
        print(text)


if __name__ == "__main__":
    try:
        main()
    except urllib.error.URLError as e:
        sys.exit(f"night.py: cannot reach {os.environ['WEISTACK']}: {e.reason}")
