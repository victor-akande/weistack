#!/usr/bin/env python3
"""Sends one signed request to one region of the cloud, and prints the answer.

    road.py REGION METHOD SERVICE PATH [BODY] [-key ID]

    road.py af-north-1 POST kms '/v1.0/{project}/kms/list-keys' '{}'
    road.py af-north-1 PUT obs /house-in-egypt -key ID

It connects to WeiStack, and names the region the way a real client does: in
the host, such as kms.af-north-1.myhuaweicloud.com. {project} in PATH becomes
the ID of the account's project in that region. A BODY that starts with @
names a file to read it from; @- is what is piped in. -key locks a new
bucket with a KMS key: OBS encrypts everything put into it with that key.

The signing of every service but OBS is cloud.py's, from the
agents-on-the-record example.
"""
import base64
import email.utils
import hashlib
import hmac
import json
import pathlib
import sys
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "agents-on-the-record"))
sys.dont_write_bytecode = True
import cloud  # noqa: E402

LOCK = "x-obs-server-side-encryption"


def send(host, method, path, data=b"", lock=None):
    """Signs a request for host, and sends it to WeiStack."""
    ak, sk = cloud.setting("HW_ACCESS_KEY"), cloud.setting("HW_SECRET_KEY")
    ctype = "application/json" if data else ""
    if host.startswith("obs."):
        headers = {LOCK: "kms", f"{LOCK}-kms-key-id": lock} if lock else {}
        date = email.utils.formatdate(usegmt=True)
        signed = "".join(f"{k}:{v}\n" for k, v in sorted(headers.items()))
        to_sign = f"{method}\n\n{ctype}\n{date}\n{signed}{path}"
        signature = base64.b64encode(hmac.new(sk.encode(), to_sign.encode(), hashlib.sha1).digest()).decode()
        headers.update({"Date": date, "Authorization": f"OBS {ak}:{signature}"})
    else:
        bare, _, query = path.partition("?")
        headers = cloud.sdk_headers(method, host, bare, query, data, ak, sk)
    headers["Host"] = host
    if ctype:
        headers["Content-Type"] = ctype
    request = urllib.request.Request(cloud.setting("WEISTACK") + path, data=data or None, method=method, headers=headers)
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def main():
    args, lock = sys.argv[1:], None
    if len(args) > 2 and args[-2] == "-key":
        args, lock = args[:-2], args[-1]
    if len(args) not in (4, 5):
        sys.exit(__doc__)
    region, method, service, path, body = (args + [""])[:5]
    if body.startswith("@"):
        body = sys.stdin.read() if body == "@-" else pathlib.Path(body[1:]).read_text(encoding="utf-8")
        if not body:
            sys.exit("road.py: there is nothing to send")
    if "{project}" in path:
        status, _, raw = send("iam.myhuaweicloud.com", "GET", f"/v3/projects?name={region}")
        if status >= 300:
            sys.exit(f"{status} {raw.decode(errors='replace')}")
        path = path.replace("{project}", json.loads(raw)["projects"][0]["id"])
    status, headers, raw = send(f"{service}.{region}.myhuaweicloud.com", method, path, body.encode(), lock)
    text = raw.decode(errors="replace")
    if status >= 300:
        sys.exit(f"{status} {text}")
    if method == "HEAD":
        for name in (LOCK, f"{LOCK}-kms-key-id"):
            print(f"{name}: {headers.get(name)}")
    elif service == "obs":
        sys.stdout.write(text)
    elif text:
        print(json.dumps(json.loads(text), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except urllib.error.URLError as e:
        sys.exit(f"road.py: cannot reach {cloud.setting('WEISTACK')}: {e.reason}")
