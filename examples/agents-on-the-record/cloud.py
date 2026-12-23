#!/usr/bin/env python3
"""Sends one signed request to the cloud and prints the response.

    ./cloud.py METHOD SERVICE PATH [BODY]

    ./cloud.py GET vpc '/v1/{project}/vpcs'
    ./cloud.py PUT obs /staging-record
    ./cloud.py PUT rms '/v1/resource-manager/domains/{account}/tracker-config' @recorder.json

It is what an SDK does, in one file with no dependency: it signs the
request with an access key and checks the server's certificate. A BODY
that starts with @ names a file to read it from. {project} and {account}
in PATH and BODY become the project's and the account's IDs.

It reads its settings from the environment:

    WEISTACK                          the cloud's address, https://192.168.1.20:8781
    WEISTACK_CA                       the CA certificate that address must prove
    HW_ACCESS_KEY, HW_SECRET_KEY      who is calling
    PROJECT, ACCOUNT                  the IDs {project} and {account} stand for

It exits 1 on any answer of 300 or more, and prints it on stderr. The
response's body goes to stdout: JSON indented, anything else as it came.
"""
import base64
import datetime
import email.utils
import hashlib
import hmac
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


def setting(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"cloud.py: {name} is not set")
    return v


def sdk_headers(method, host, path, query, body, ak, sk):
    """Huawei Cloud's API signature, SDK-HMAC-SHA256: every service but OBS."""
    date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    pairs = sorted(urllib.parse.parse_qsl(query, keep_blank_values=True))
    canonical = "\n".join([
        method,
        urllib.parse.quote(urllib.parse.unquote(path), safe="/~") + ("" if path.endswith("/") else "/"),
        urllib.parse.urlencode(pairs, quote_via=urllib.parse.quote, safe="~"),
        f"host:{host}", f"x-sdk-date:{date}", "", "host;x-sdk-date",
        hashlib.sha256(body).hexdigest()])
    to_sign = f"SDK-HMAC-SHA256\n{date}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    signature = hmac.new(sk.encode(), to_sign.encode(), hashlib.sha256).hexdigest()
    return {"X-Sdk-Date": date,
            "Authorization": f"SDK-HMAC-SHA256 Access={ak}, SignedHeaders=host;x-sdk-date, Signature={signature}"}


def obs_headers(method, resource, ctype, ak, sk):
    """OBS's own signature, over the bucket and object only."""
    date = email.utils.formatdate(usegmt=True)
    to_sign = f"{method}\n\n{ctype}\n{date}\n{resource}"
    signature = base64.b64encode(hmac.new(sk.encode(), to_sign.encode(), hashlib.sha1).digest()).decode()
    return {"Date": date, "Authorization": f"OBS {ak}:{signature}"}


def request(method, service, path, body=None):
    """Sends the request; returns the status and the raw body."""
    base, ak, sk = setting("WEISTACK").rstrip("/"), setting("HW_ACCESS_KEY"), setting("HW_SECRET_KEY")
    for name in ("project", "account"):
        if "{" + name + "}" in path + (body or ""):
            value = setting(name.upper())
            path = path.replace("{" + name + "}", value)
            body = body and body.replace("{" + name + "}", value)
    path, _, query = path.partition("?")
    path = urllib.parse.quote(path, safe="/:~%")
    data = (body or "").encode()
    ctype = "application/json" if data else ""
    host = urllib.parse.urlsplit(base).netloc
    if service == "obs":
        headers = obs_headers(method, path, ctype, ak, sk)
    else:
        path = f"/{service}{path}"
        headers = sdk_headers(method, host, path, query, data, ak, sk)
    url = base + (f"/obs{path}" if service == "obs" else path) + (f"?{query}" if query else "")
    if ctype:
        headers["Content-Type"] = ctype
    ctx = ssl.create_default_context(cafile=setting("WEISTACK_CA")) if base.startswith("https:") else None
    # No proxy: this talks to WeiStack directly, and to nothing else.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         *([urllib.request.HTTPSHandler(context=ctx)] if ctx else []))
    req = urllib.request.Request(url, data=data or None, method=method, headers=headers)
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def main():
    if len(sys.argv) not in (4, 5):
        sys.exit(__doc__)
    args = sys.argv[1:]
    if len(args) == 4 and args[3].startswith("@"):
        with open(args[3][1:], encoding="utf-8") as f:
            args[3] = f.read()
    try:
        status, raw = request(*args)
    except urllib.error.URLError as e:
        sys.exit(f"cloud.py: cannot reach {os.environ['WEISTACK']}: {e.reason}")
    if status >= 300:
        print(f"cloud.py: {status} {raw.decode(errors='replace')}", file=sys.stderr)
        sys.exit(1)
    try:
        print(json.dumps(json.loads(raw), indent=2))
    except ValueError:
        sys.stdout.buffer.write(raw)


if __name__ == "__main__":
    main()
